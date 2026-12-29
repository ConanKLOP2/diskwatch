//! `diskwatch` command line.

use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use diskwatch::duration::parse_interval;
use diskwatch::export::{ExportFormat, ExportOptions};

use diskwatch::filter_args::{combine, parse_filter, parse_path, parse_process};
use diskwatch::presets::parse_preset;
use diskwatch::volume::parse_volume;
use diskwatch::watch_config::parse_profile_choice;
use diskwatch_core::profile::ProfileChoice;
use diskwatch_core::watch_presets::{Overrides, Preset};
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
    /// Do not ask Windows for the names of files that were already open when tracing starts
    /// (a short second trace session; on by default)
    #[arg(long, global = true)]
    no_name_rundown: bool,
    #[command(subcommand)]
    command: Cmd,
}

/// What `top` counts (D100).
#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Level {
    File,
    Disk,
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
    /// Filter in one small language: `pid=1234`, `pname=chrome.exe` (exact), `pname~chrome` or
    /// `path~cache` (substring), all case-insensitive; different keys must all match, repeat a
    /// key to allow either value, plain words match the process name or the path; quote text
    /// with spaces ("program files")
    #[arg(long, value_name = "EXPR", value_parser = parse_filter)]
    filter: Option<Filter>,
    /// Only processes whose name contains this text (case-insensitive; same as `pname~`)
    #[arg(long, value_parser = parse_process)]
    process: Option<Filter>,
    /// Only files whose path contains this text (case-insensitive; same as `path~`)
    #[arg(long, value_parser = parse_path)]
    path: Option<Filter>,
}

#[derive(clap::Args)]
struct VolumeOpt {
    /// Only this drive letter, such as C or C: (default: whole disks; letters only, no paths)
    #[arg(long, value_name = "LETTER", value_parser = parse_volume)]
    volume: Option<String>,
}

#[derive(clap::Args)]
struct PresetOpt {
    /// Also run a named alert preset (low-free-space, long-queue, busy-disk); repeat the flag or
    /// separate names with commas. Off by default
    #[arg(long = "preset", value_name = "NAME", value_delimiter = ',', value_parser = parse_preset)]
    names: Vec<Preset>,
    /// List the alert presets and exit
    #[arg(long)]
    list_presets: bool,
    /// Alert when a volume has less free space than this percentage (turns low-free-space on)
    #[arg(long, value_name = "PERCENT", allow_negative_numbers = true)]
    min_free_percent: Option<f64>,
    /// Alert when a disk's queue length stays at this or above (turns long-queue on)
    #[arg(long, value_name = "LENGTH", allow_negative_numbers = true)]
    queue_length: Option<f64>,
    /// Alert when a disk stays busy this percentage of the time or more (turns busy-disk on)
    #[arg(long, value_name = "PERCENT", allow_negative_numbers = true)]
    busy_percent: Option<f64>,
    /// Seconds long-queue and busy-disk look back (10 to 3600, default 60)
    #[arg(long, value_name = "SECONDS")]
    sustain_secs: Option<u64>,
}

impl PresetOpt {
    fn overrides(&self) -> Overrides {
        Overrides {
            min_free_percent: self.min_free_percent,
            queue_length: self.queue_length,
            busy_percent: self.busy_percent,
            sustain_secs: self.sustain_secs,
        }
    }
}

#[derive(clap::Args)]
struct ReconcileOpt {
    /// Add a line per disk that sets what the file system was asked to move (ETW) against what
    /// the physical disk moved (needs an elevated terminal; D67)
    #[arg(long)]
    reconcile: bool,
    /// With --reconcile: also trace the disk events (DiskIo), so the disk bytes are measured
    /// instead of sampled from performance counters (Administrator only; off by default)
    #[arg(long, requires = "reconcile")]
    disk_io: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Per-disk totals, with the drive letters on each disk and their own rates, from
    /// performance counters (no administrator rights needed)
    Disks {
        #[command(flatten)]
        reconcile: ReconcileOpt,
        /// With --reconcile: seconds to collect and compare (default 5)
        #[arg(long, default_value_t = 5, requires = "reconcile")]
        window: u64,
    },
    /// Live top processes or files per disk (needs an elevated terminal). It prints one block
    /// after another without clearing the screen, so with -n it works as a batch command
    Top {
        /// Only this disk number (default: every disk, one block each)
        #[arg(long)]
        disk: Option<u32>,
        #[command(flatten)]
        volume: VolumeOpt,
        #[command(flatten)]
        reconcile: ReconcileOpt,
        #[arg(long, value_enum, default_value = "file")]
        by: By,
        #[arg(long, value_enum, default_value = "bytes")]
        sort: Sort,
        /// What is counted: every file operation (`file`, includes reads the cache answered) or
        /// only what reaches the physical disk (`disk`, Administrator; process rows, and a file
        /// when Windows can still say which one it is)
        #[arg(long, value_enum, default_value = "file")]
        level: Level,
        /// Refresh interval, e.g. 500ms, 1s, 2m
        #[arg(short = 'd', long, default_value = "1s", value_parser = parse_interval)]
        interval: Duration,
        /// Averaging window in seconds
        #[arg(long, default_value_t = 5)]
        window: u64,
        /// Rows per disk
        #[arg(long, default_value_t = 10)]
        count: usize,
        /// Stop after N refreshes (0 = until Ctrl+C)
        #[arg(short = 'n', long, default_value_t = 0)]
        iterations: u64,
        /// Hide disks, volumes and rows with no I/O in the last 3 seconds
        #[arg(long)]
        active_only: bool,
        /// Show totals since the start (bytes and operations) instead of rates over the window;
        /// with --active-only, only the rows that also had I/O in the last 3 seconds
        #[arg(long)]
        cumulative: bool,
        #[command(flatten)]
        filters: Filters,
    },
    /// Look for a newer build in a folder on this machine and, when asked, install it (D113).
    /// Nothing is downloaded. Without `--install` it only says what it found.
    Update {
        /// The folder holding the newer `diskwatch.exe` and `diskwatch-gui.exe` (an absolute
        /// path on a local drive)
        #[arg(long, value_name = "FOLDER")]
        from: String,
        /// Replace the installed files (needs rights to write the install folder, so an
        /// elevated terminal) with the ones approved by `--approve`
        #[arg(long, requires = "approve")]
        install: bool,
        /// `name=sha256` of a file to install, as printed by the check; the install refuses a
        /// file whose bytes no longer have that hash
        #[arg(long, value_name = "NAME=SHA256")]
        approve: Vec<String>,
        /// With --install: first wait for this process (the running window) to end
        #[arg(long, value_name = "PID", requires = "install")]
        wait_pid: Option<u32>,
        /// With --install: start `diskwatch-gui.exe` again afterwards, with `--lang` as given
        #[arg(long, value_name = "LANG", requires = "install")]
        relaunch_lang: Option<String>,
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
        /// Also trace the disk events (DiskIo) when this process collects locally, so
        /// `reconcile` numbers are measured instead of sampled (Administrator only; off by default)
        #[arg(long)]
        disk_io: bool,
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
        #[command(flatten)]
        presets: PresetOpt,
    },
    /// Interactive terminal UI with one tab per disk (needs an elevated terminal)
    Tui {
        /// Hide rows, and the tabs of other disks, with no I/O in the last 3 seconds (key: a)
        #[arg(long)]
        active_only: bool,
        /// Also keep totals since the start and show them (key t switches back and forth)
        #[arg(long)]
        cumulative: bool,
        /// Run this view without administrator rights and get the data from a small elevated
        /// helper, started now with the Windows administrator prompt. WARNING: the file activity
        /// of every user and program is then readable by any program of yours
        #[arg(long)]
        connect_collector: bool,
    },
    /// The elevated helper of `tui --connect-collector` and of the GUI button (D75). It traces
    /// for the one program that started it and is of no use by hand
    Collector {
        /// Names the pipe (32 hex digits)
        #[arg(long, value_name = "HEX", value_parser = diskwatch_ipc::collector::proto::parse_pipe_id)]
        pipe_id: String,
        /// The only process that may connect
        #[arg(long, value_name = "PID")]
        client_pid: u32,
        /// That process's creation time (FILETIME)
        #[arg(long, value_name = "TIME")]
        client_start: u64,
    },
    /// Start a program, count the file I/O of it and its child processes while it runs, print a
    /// summary on stderr and exit with its exit code (needs an elevated terminal). No shell is
    /// involved. WARNING: the program and every process it starts run with Administrator rights.
    /// A bare name is looked up in System32, then PATH (not in diskwatch's own folder)
    Run {
        /// Rows per disk in the process and file tables (0: totals only; at most 1000)
        #[arg(long, default_value_t = 10)]
        count: usize,
        /// The program and its arguments, after `--`
        #[arg(last = true, required = true, value_name = "COMMAND")]
        command: Vec<std::ffi::OsString>,
    },
    /// Compare two JSON captures written by `export`: changes per disk, volume, process and,
    /// when both files contain paths, per file (reads the two files only)
    Compare {
        /// The earlier (baseline) capture
        a: std::path::PathBuf,
        /// The later capture; changes are B minus A
        b: std::path::PathBuf,
        /// Rows per section, biggest change first
        #[arg(long, default_value_t = 20)]
        count: usize,
        /// Compare bytes per second, each capture divided by its own window
        #[arg(long)]
        per_second: bool,
    },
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
        /// Replace the --output file when it already exists
        #[arg(long, requires = "output")]
        force: bool,
        /// Only this disk number (default: every disk)
        #[arg(long)]
        disk: Option<u32>,
        #[command(flatten)]
        volume: VolumeOpt,
        #[command(flatten)]
        filters: Filters,
        /// Also write the file rows with full paths (default: no file names are exported)
        #[arg(long)]
        include_paths: bool,
        /// End-of-run totals only: leave out the per-second history rows
        #[arg(long)]
        summary: bool,
    },
}

fn sort_by(s: Sort) -> SortBy {
    match s {
        Sort::Bytes => SortBy::Bytes,
        Sort::Iops => SortBy::Iops,
    }
}

fn filter(f: Filters) -> Filter {
    combine(f.filter, f.process, f.path)
}

/// `compare A B`: read the two captures and print the differences.
#[cfg(windows)]
fn compare(a: &std::path::Path, b: &std::path::Path, options: diskwatch::compare::Options) -> i32 {
    use diskwatch::compare::{load, render};
    match load(a).and_then(|a| render(&a, &load(b)?, &options)) {
        Ok(text) => {
            print!("{text}");
            0
        }
        // Not written to the error log: the message names the user's files.
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

/// `0.2.0 (7f63581, built 2026-12-01 07:49)`: version, git commit and the executable's file time
/// in local time (D48).
fn version_line() -> String {
    let b = diskwatch_core::buildinfo::current();
    b.cli_line(b.built_text(diskwatch::localtime::offset_secs).as_deref())
}

/// Whether this run keeps an error log: not when asked not to, and never the elevated helper,
/// which writes no file (D75).
fn wants_error_log(no_error_log: bool, cmd: &Cmd) -> bool {
    !no_error_log && !matches!(cmd, Cmd::Collector { .. })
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
    if wants_error_log(cli.no_error_log, &cli.command) {
        // Panics and collector failures go to errors.jsonl (see D35); `--no-error-log` skips it.
        diskwatch_core::error_log::init(diskwatch_core::error_log::default_path(), "cli");
    }
    #[cfg(windows)]
    diskwatch_etw::rundown::set_enabled(!cli.no_name_rundown);
    #[cfg(windows)]
    let code = run(cli.command);
    #[cfg(not(windows))]
    let code = {
        eprintln!("diskwatch only runs on Windows");
        2
    };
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

#[cfg(windows)]
fn run(cmd: Cmd) -> i32 {
    match cmd {
        Cmd::Disks { reconcile, window } => disks(reconcile, window.clamp(1, 300)),
        Cmd::Tui {
            active_only,
            cumulative,
            connect_collector,
        } => tui(active_only, cumulative, connect_collector),
        Cmd::Collector {
            pipe_id,
            client_pid,
            client_start,
        } => collector(diskwatch_ipc::collector::proto::LaunchArgs {
            pipe_id,
            client_pid,
            client_start,
        }),
        Cmd::Run { count, command } => run_command(count, &command),
        Cmd::Compare {
            a,
            b,
            count,
            per_second,
        } => compare(&a, &b, diskwatch::compare::Options { count, per_second }),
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
            presets,
        } => {
            if presets.list_presets {
                print!("{}", diskwatch::presets::list_presets());
                return 0;
            }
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
            let rules = match diskwatch_core::watch_presets::PresetRules::build(
                &presets.names,
                profile,
                &presets.overrides(),
            ) {
                Ok(r) => r,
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
                rules,
            )
        }
        Cmd::Update {
            from,
            install,
            approve,
            wait_pid,
            relaunch_lang,
        } => update_command(&from, install, &approve, wait_pid, relaunch_lang.as_deref()),
        Cmd::Mcp {
            allow_full_paths,
            hide_process_names,
            disk_io,
            no_bridge,
            profile,
        } => mcp(
            allow_full_paths,
            hide_process_names,
            no_bridge,
            disk_io,
            profile,
        ),
        Cmd::Top {
            disk,
            volume,
            reconcile,
            by,
            sort,
            level,
            interval,
            window,
            count,
            iterations,
            active_only,
            cumulative,
            filters,
        } => top(
            disk,
            volume.volume,
            reconcile,
            by,
            sort_by(sort),
            level,
            interval,
            window.clamp(1, 3600),
            count,
            iterations,
            filter(filters),
            active_only,
            cumulative,
        ),
        Cmd::Export {
            format,
            seconds,
            top,
            sort,
            output,
            force,
            disk,
            volume,
            filters,
            include_paths,
            summary,
        } => export(
            format,
            ExportArgs {
                seconds: seconds.clamp(1, 86_400),
                top,
                by: sort_by(sort),
                filter: filter(filters),
                disk,
                volume: volume.volume,
                include_paths,
                summary,
            },
            output,
            force,
        ),
    }
}

/// Resolve `--profile` once at start-up: `auto` looks at the physical disks the tool is about
/// to monitor (the PDH instances), a fixed choice skips detection.
#[cfg(windows)]
fn resolve_profile_live(choice: ProfileChoice) -> diskwatch_core::profile::Profile {
    let disks = monitored_disks(choice, diskwatch::live::disk_labels);
    diskwatch::watch_config::resolve_profile(choice, &disks, diskwatch_pdh::detect_nvme)
}

/// The disks `auto` has to look at, in order; a fixed profile does not even list them.
#[cfg(windows)]
fn monitored_disks(
    choice: ProfileChoice,
    labels: impl FnOnce() -> std::collections::HashMap<u32, String>,
) -> Vec<u32> {
    if matches!(choice, ProfileChoice::Fixed(_)) {
        return Vec::new();
    }
    let mut disks: Vec<u32> = labels().into_keys().collect();
    disks.sort_unstable();
    disks
}

#[cfg(windows)]
fn disks(reconcile: ReconcileOpt, window: u64) -> i32 {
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
    // Kind and span of each drive letter (no administrator rights needed for this query).
    let notes = diskwatch_etw::volumes::build_volume_map().notes();
    print!(
        "{}",
        diskwatch::volume::disks_table(&rows, &volumes, &notes)
    );
    if reconcile.reconcile {
        let disks: Vec<u32> = rows.iter().map(|r| r.disk).collect();
        return disks_reconcile(&disks, window, reconcile.disk_io);
    }
    0
}

/// What a command collects: the disk events when asked for, and the second set of rows only for
/// the disk level.
#[cfg(windows)]
fn live_options(disk_io: bool, level: Level) -> diskwatch::live::LiveOptions {
    diskwatch::live::LiveOptions {
        disk_io,
        physical_level: level == Level::Disk,
    }
}

/// The line comparing file and disk bytes: asked for, and only beside file-level rows.
#[cfg(windows)]
fn shows_gap(reconcile: bool, level: Level) -> bool {
    reconcile && level == Level::File
}

/// `disks --reconcile`: collect for `window` seconds, then print one line per disk comparing the
/// file-level bytes with the physical ones. Needs ETW, i.e. an elevated terminal.
#[cfg(windows)]
fn disks_reconcile(disks: &[u32], window: u64, disk_io: bool) -> i32 {
    use diskwatch::live::Live;
    use diskwatch::reconcile::PdhRecorder;
    let stop = install_ctrlc();
    let live = match Live::start_with(
        diskwatch::reconcile::window_config(window),
        live_options(disk_io, Level::File),
    ) {
        Ok(l) => l,
        Err(e) => {
            report_live_error(&e);
            eprintln!("reconcile needs the file-level events, so it needs an elevated terminal");
            return 1;
        }
    };
    if let Some(refused) = disk_refusal(Level::File, disk_io, live.disk_status()) {
        eprintln!("{}", refused.text);
    }
    let rec = PdhRecorder::start();
    let collect = diskwatch::reconcile::collect_secs(window);
    eprintln!("collecting for {collect} s to compare {window} s...");
    if !sleep_unless_stopped(Duration::from_secs(collect), &stop) {
        return 130;
    }
    let gaps: Vec<_> = disks
        .iter()
        .map(|d| (*d, live.gap(*d, window, &rec.history(*d))))
        .collect();
    print!("{}", diskwatch::render::reconcile_block(&gaps));
    print!(
        "{}",
        disk_footer(
            Level::File,
            live.disk_status(),
            live.disk_events_lost(),
            Some(&rec),
            diskwatch::live::now_ms()
        )
    );
    if let Some(s) = live.stats() {
        print!(
            "{}",
            diskwatch::volume::not_attributable_line(&s.decode.not_attributable)
        );
    }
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
    stop_traces_on_console_end();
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

/// The refreshes of `top`: wait, then show, until `stop` is set, `wait` says it was interrupted
/// or `iterations` blocks were shown (0: no limit).
#[cfg(windows)]
fn refresh_loop(
    iterations: u64,
    stop: &std::sync::atomic::AtomicBool,
    mut wait: impl FnMut() -> bool,
    mut show: impl FnMut(),
) {
    let mut n = 0u64;
    while !stop.load(std::sync::atomic::Ordering::SeqCst) {
        if !wait() {
            break;
        }
        show();
        n = n.saturating_add(1);
        if iterations != 0 && n >= iterations {
            break;
        }
    }
}

/// The aggregator config of `top`: the history its window needs, with a floor because the disk
/// events arrive a couple of seconds late.
#[cfg(windows)]
fn top_config(window: u64) -> Config {
    diskwatch::reconcile::window_config(window.max(8))
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn top(
    disk: Option<u32>,
    volume: Option<String>,
    reconcile: ReconcileOpt,
    by: By,
    sort: SortBy,
    level: Level,
    interval: Duration,
    window: u64,
    count: usize,
    iterations: u64,
    filter: Filter,
    active_only: bool,
    cumulative: bool,
) -> i32 {
    use diskwatch::live::{LabelWatch, Live};
    let stop = install_ctrlc();
    // Totals since the start are only collected when asked for.
    let (totals, observer) = totals_observer(cumulative);
    let live = match Live::start_observed(
        top_config(window),
        live_options(reconcile.disk_io, level),
        observer,
    ) {
        Ok(l) => l,
        Err(e) => {
            report_live_error(&e);
            return 1;
        }
    };
    // The disk level asked for and not there: say why instead of printing empty tables.
    if let Some(refused) = disk_refusal(level, reconcile.disk_io, live.disk_status()) {
        eprintln!("{}", refused.text);
        if refused.fatal {
            return 1;
        }
    }
    let recorder =
        needs_pdh(reconcile.reconcile, level).then(diskwatch::reconcile::PdhRecorder::start);
    let labels = LabelWatch::start();
    let wait = || sleep_unless_stopped(interval, &stop);
    refresh_loop(iterations, &stop, wait, || {
        let render = |agg: &diskwatch_core::Aggregator, now: u64| {
            // `gap_in`, not `gap`: the aggregator is already locked here. The gap compares
            // file level with the disk, so it has no meaning at the disk level.
            let gap_of = |d: u32| {
                let r = recorder.as_ref()?;
                live.gap_in(agg, now, d, window, &r.history(d))
            };
            // Lock order: the aggregator (held here) before the totals.
            let running = totals.as_ref().and_then(|t| t.lock().ok());
            diskwatch::volume::top_text(
                agg,
                now,
                &diskwatch::volume::TopView {
                    disk,
                    volume: volume.as_deref(),
                    by_file: matches!(by, By::File),
                    sort,
                    // no longer than what was collected, or early rates come out too low
                    window: live.shown_window_secs(window, now),
                    count,
                    filter: &filter,
                    gap: recorder
                        .as_ref()
                        .filter(|_| shows_gap(reconcile.reconcile, level))
                        .map(|_| &gap_of as &dyn Fn(u32) -> _),
                    active_only,
                    cumulative: running.as_deref(),
                },
                &labels.current(),
            )
        };
        let text = match level {
            Level::File => live.with(render),
            Level::Disk => live.with_physical(render),
        }
        .unwrap_or_default();
        let stats = live.stats();
        let disk = disk_footer(
            level,
            live.disk_status(),
            live.disk_events_lost(),
            recorder.as_ref(),
            diskwatch::live::now_ms(),
        );
        println!("{text}{}{disk}", stats_line(stats.as_ref()));
    });
    0
}

/// Why the disk events asked for are not there, and whether the command has nothing left to do.
#[cfg(windows)]
struct DiskRefusal {
    text: String,
    fatal: bool,
}

/// `None` when the disk events were not asked for or are collected.
#[cfg(windows)]
fn disk_refusal(
    level: Level,
    disk_io: bool,
    status: diskwatch_etw::session::DiskStatus,
) -> Option<DiskRefusal> {
    let diskwatch_etw::session::DiskStatus::Unavailable(why) = status else {
        return None;
    };
    if level == Level::Disk {
        Some(DiskRefusal {
            text: format!("the disk level is not available: {why}. Use --level file."),
            fatal: true,
        })
    } else {
        disk_io.then(|| DiskRefusal {
            text: format!(
                "disk events are not available: {why}. The disk bytes are sampled from the \
                 performance counters."
            ),
            fatal: false,
        })
    }
}

/// The PDH sampler runs for the gap line, and to notice a silent disk level (D112).
#[cfg(windows)]
fn needs_pdh(reconcile: bool, level: Level) -> bool {
    reconcile || level == Level::Disk
}

/// What the disk trace delivered, and a warning when it is silent or gone (D112). `counters` are
/// the performance counters the silence is judged by. Empty without a disk trace.
#[cfg(windows)]
fn disk_footer(
    level: Level,
    status: diskwatch_etw::session::DiskStatus,
    lost: Option<u64>,
    counters: Option<&diskwatch::reconcile::PdhRecorder>,
    now_ms: u64,
) -> String {
    use diskwatch_etw::session::{DiskStatus, DiskUnavailable};
    let a = match status {
        DiskStatus::Running(a) => a,
        // The other reasons were said before the first refresh.
        DiskStatus::Unavailable(why @ DiskUnavailable::Stopped) => {
            let next = if level == Level::Disk {
                "The tables of the disk level are out of date. Use --level file."
            } else {
                "The disk bytes are sampled from the performance counters."
            };
            return format!("WARNING: {why}. {next}\n");
        }
        _ => return String::new(),
    };
    let last = a.last_event_ms.map_or("never".to_string(), |t| {
        format!("{} s ago", now_ms.saturating_sub(t) / 1000)
    });
    let mut out = format!(
        "[disk events: {}  last: {last}  lost in the disk session: {}]\n",
        a.events,
        lost.map_or("?".to_string(), |v| v.to_string())
    );
    if counters.is_some_and(|c| c.events_missing(now_ms, a.quiet_since_ms())) {
        let quiet = now_ms.saturating_sub(a.quiet_since_ms()) / 1000;
        let next = if level == Level::Disk {
            "the tables of the disk level are empty or out of date. Use --level file."
        } else {
            "do not trust disk bytes that are said to be measured."
        };
        out.push_str(&format!(
            "WARNING: the disks are busy (performance counters) but no disk event has arrived \
             for {quiet} s, so {next}\n"
        ));
    }
    out
}

/// Whether the console is going away and the process with it, without any destructor: the window
/// was closed, or the user logs off or shuts down.
#[cfg(windows)]
fn ends_the_process(kind: u32) -> bool {
    use windows::Win32::System::Console::{
        CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
    };
    [CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT].contains(&kind)
}

#[cfg(windows)]
fn on_console_end(kind: u32, stop: impl FnOnce()) {
    if ends_the_process(kind) {
        stop();
    }
}

#[cfg(windows)]
unsafe extern "system" fn console_end(kind: u32) -> windows::core::BOOL {
    on_console_end(kind, diskwatch_etw::session::stop_own_sessions);
    // Not handled here: the next handler (Ctrl+C's flag, or the default) goes on.
    false.into()
}

/// Stop this process's trace sessions when its console is closed. Handlers run newest first, so
/// call it after `ctrlc::set_handler`, which ends the chain.
#[cfg(windows)]
fn stop_traces_on_console_end() {
    // SAFETY: a plain function that stays valid for the whole process. Failure leaves the
    // sessions to the clean-up of the next elevated start.
    let _ =
        unsafe { windows::Win32::System::Console::SetConsoleCtrlHandler(Some(console_end), true) };
}

/// The running totals of `--cumulative` and the observer that feeds them (a no-op without).
#[cfg(windows)]
fn totals_observer(
    wanted: bool,
) -> (
    Option<std::sync::Arc<std::sync::Mutex<diskwatch::cumulative::Cumulative>>>,
    diskwatch::live::Observer,
) {
    use diskwatch::cumulative::Cumulative;
    use std::sync::{Arc, Mutex};
    if !wanted {
        return (None, Box::new(|_| {}));
    }
    let totals = Arc::new(Mutex::new(Cumulative::new(diskwatch::live::now_ms())));
    let feed = Arc::clone(&totals);
    (
        Some(totals),
        Box::new(move |ev| {
            if let Ok(mut t) = feed.lock() {
                t.record(ev);
            }
        }),
    )
}

/// Exit code when the command of `run` cannot be started.
#[cfg(windows)]
const CANNOT_START: i32 = 127;

/// `run -- program args`: collect, start the program directly (no shell), follow it and its
/// descendants through a job object, print the summary and return the program's exit code.
#[cfg(windows)]
fn run_command(count: usize, command: &[std::ffi::OsString]) -> i32 {
    use diskwatch::job::JobWatch;
    use diskwatch::live::{disk_labels, now_ms, Live, LiveOptions};
    use diskwatch::proctree::{Change, LATE_MS};
    use diskwatch::run::{
        launch, program_exists, reject_batch_file, resolve_program, summary, Outcome, Session,
        INTERRUPTED,
    };
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::Instant;
    let Some((program, args)) = command.split_first() else {
        eprintln!("no command given: diskwatch run -- <command> [args]");
        return 2;
    };
    if let Err(e) = reject_batch_file(program) {
        eprintln!("{e}");
        return 2;
    }
    let system_dir =
        std::env::var_os("SystemRoot").map(|root| std::path::PathBuf::from(root).join("System32"));
    let path_var = std::env::var_os("PATH");
    let program = match resolve_program(
        program,
        system_dir.as_deref(),
        path_var.as_deref(),
        program_exists,
    ) {
        Ok(p) => p,
        // Not written to the error log: the message names the user's program.
        Err(e) => {
            eprintln!("{e}");
            return CANNOT_START;
        }
    };
    // The first Ctrl+C reaches the command too (same console): wait for it to react. A second
    // one stops waiting.
    let interrupts = Arc::new(AtomicU32::new(0));
    let pressed = Arc::clone(&interrupts);
    let _ = ctrlc::set_handler(move || {
        pressed.fetch_add(1, Ordering::SeqCst);
    });
    stop_traces_on_console_end();
    let session = Arc::new(Mutex::new(Session::new(std::process::id(), now_ms())));
    let job: Arc<OnceLock<JobWatch>> = Arc::new(OnceLock::new());
    let (s, j) = (Arc::clone(&session), Arc::clone(&job));
    // Tracing starts first: without administrator rights the command is never started.
    let live = match Live::start_observed(
        diskwatch::run::collector_config(),
        LiveOptions::default(),
        Box::new(move |ev| {
            if let Ok(mut s) = s.lock() {
                // Starts and exits queued before this event was delivered are applied first.
                if let Some(job) = j.get() {
                    job.drain(|c| s.change(c, now_ms()));
                }
                s.event(ev);
            }
        }),
    ) {
        Ok(l) => l,
        Err(e) => {
            report_live_error(&e);
            eprintln!("the command was not started");
            return 1;
        }
    };
    match JobWatch::attach_current() {
        Ok(w) => {
            let _ = job.set(w);
        }
        Err(e) => {
            report_error(&format!("cannot track child processes: {e}"));
            eprintln!("the command was not started");
            return 1;
        }
    }
    let follow = || {
        if let (Ok(mut s), Some(job)) = (session.lock(), job.get()) {
            job.drain(|c| s.change(c, now_ms()));
        }
    };
    let started = now_ms();
    let Some(spawned) = launch(
        &program,
        &interrupts,
        |line| eprintln!("{line}"),
        || std::process::Command::new(&program).args(args).spawn(),
    ) else {
        return INTERRUPTED; // dropping `live` stops the ETW session
    };
    let mut child = match spawned {
        Ok(c) => c,
        // Not written to the error log: the message names the user's program.
        Err(e) => {
            eprintln!("cannot start {}: {e}", program.display());
            return CANNOT_START;
        }
    };
    if let Ok(mut s) = session.lock() {
        s.command_started(child.id(), started);
    }
    let outcome = loop {
        follow();
        match child.try_wait() {
            Ok(Some(status)) => break Outcome::Exited(status.code().unwrap_or(1)),
            Ok(None) => {}
            Err(e) => {
                report_error(&format!("cannot wait for the command: {e}"));
                break Outcome::Abandoned;
            }
        }
        if interrupts.load(Ordering::SeqCst) >= 2 {
            break Outcome::Abandoned;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    follow();
    let ended = now_ms();
    if let Ok(mut s) = session.lock() {
        s.command_exited(ended);
        if matches!(outcome, Outcome::Exited(_)) {
            s.change(Change::Exited(child.id()), ended);
        }
    }
    // Events of the last moments are still on their way through the ETW buffers.
    let end = Instant::now() + Duration::from_millis(LATE_MS);
    while Instant::now() < end && interrupts.load(Ordering::SeqCst) < 2 {
        follow();
        std::thread::sleep(Duration::from_millis(50));
    }
    let stats = live.stats();
    drop(live); // stops the ETW session
    let labels = disk_labels();
    if let Ok(s) = session.lock() {
        eprint!("{}", summary(&s, outcome, ended, count, &labels));
    }
    if let Some(s) = stats {
        eprint!("whole system: {}", stats_line(Some(&s)));
    }
    match outcome {
        Outcome::Exited(code) => code,
        Outcome::Abandoned => INTERRUPTED,
    }
}

#[cfg(windows)]
fn stats_line(s: Option<&diskwatch_etw::session::CollectorStats>) -> String {
    match s {
        None => String::new(),
        Some(s) => format!(
            "[lost by ETW: {}  dropped (slow consumer): {}  unnamed: {}  unmapped: {}]\n{}{}{}",
            s.etw_lost.map_or("?".to_string(), |v| v.to_string()),
            s.backpressure_drops,
            s.decode.unnamed,
            s.decode.unmapped,
            diskwatch::volume::not_attributable_line(&s.decode.not_attributable),
            s.name_diag().map_or(String::new(), name_diag_line),
            unnamed_processes_line(&s.unnamed_processes)
        ),
    }
}

/// Which processes did the I/O without a file name (D89): process names and numbers only.
#[cfg(windows)]
fn unnamed_processes_line(rows: &[diskwatch_etw::decode::UnnamedProcess]) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let rows: Vec<String> = rows
        .iter()
        .map(|r| {
            let size = |b: u64| diskwatch_core::fmt::human_bytes(b as f64);
            let k = &r.kinds;
            format!(
                "{} {} ({} events; writes {}, paging {}, no flags {}, no file key {}, key named before {}, key named after {}, key deleted {}, key got a name delete later {}, no longer watched for a name delete (memory limit) {}, thread of another process {}, thread unknown {})",
                r.process,
                size(r.bytes),
                r.events,
                size(k.writes),
                size(k.paging),
                size(k.no_flags),
                size(k.no_key),
                size(k.key_named_before),
                size(k.key_named_after),
                size(k.key_deleted),
                size(k.key_named_by_delete),
                size(k.key_delete_unwatched),
                size(k.other_thread),
                size(k.unknown_thread),
            )
        })
        .collect();
    format!("[unnamed by process: {}]\n", rows.join("; "))
}

/// Why events have no file name (D80; the system rundown is D81).
#[cfg(windows)]
fn name_diag_line(d: diskwatch_etw::session::NameDiag) -> String {
    let rundown = match d.rundown {
        0 => "accepted".to_string(),
        code => format!("failed ({code})"),
    };
    format!(
        "[names: {} unnamed ({} events after the name table first dropped names)  name table drops: {}  names in the first 5 s: {}  rundown request: {rundown}  system rundown: {}  rundown lists: {}  names added by rundown: {}]\n",
        diskwatch_core::fmt::human_bytes(d.unnamed_bytes as f64),
        d.unnamed_after_clear,
        d.table_clears,
        d.startup_names,
        d.system,
        d.rundown_lists,
        d.rundown_names_added,
    )
}

/// What `export` was asked for, apart from the format and the output file.
struct ExportArgs {
    seconds: u64,
    top: usize,
    by: SortBy,
    filter: Filter,
    disk: Option<u32>,
    volume: Option<String>,
    include_paths: bool,
    summary: bool,
}

impl ExportArgs {
    fn options(self, now_ms: u64) -> ExportOptions {
        ExportOptions {
            now_ms,
            secs: self.seconds,
            top: self.top,
            by: self.by,
            filter: self.filter,
            disk: self.disk,
            volume: self.volume,
            include_paths: self.include_paths,
            summary: self.summary,
            // filled in from the collector by `Live::export`
            lost_events: 0,
        }
    }
}

/// The seconds an export really covers: every second bucket from the start to `now_ms`, the
/// partial ones included, and never more than were asked (Ctrl+C ends a collection early).
#[cfg(windows)]
fn collected_secs(started_ms: u64, now_ms: u64, requested: u64) -> u64 {
    (now_ms / 1000)
        .saturating_sub(started_ms / 1000)
        .saturating_add(1)
        .min(requested)
}

/// The aggregator of `export` keeps everything it collects.
#[cfg(windows)]
fn export_config(seconds: u64) -> Config {
    Config {
        history_secs: seconds.max(1),
        ..Config::default()
    }
}

#[cfg(windows)]
fn export(
    format: Format,
    args: ExportArgs,
    output: Option<std::path::PathBuf>,
    force: bool,
) -> i32 {
    use diskwatch::live::Live;
    // Said before the collection, not after it.
    if let Some(p) = output.as_deref().filter(|p| !force && p.exists()) {
        eprintln!("{} already exists; use --force to replace it", p.display());
        return 1;
    }
    let seconds = args.seconds;
    let stop = install_ctrlc();
    let live = match Live::start(export_config(seconds)) {
        Ok(l) => l,
        Err(e) => {
            report_live_error(&e);
            return 1;
        }
    };
    let started_ms = diskwatch::live::now_ms();
    // Ctrl+C ends the collection early; what was collected is still exported.
    let _ = sleep_unless_stopped(Duration::from_secs(seconds), &stop);
    let format = match format {
        Format::Csv => ExportFormat::Csv,
        Format::Json => ExportFormat::Json,
    };
    let text = live
        .export(format, |now| {
            let mut o = args.options(now);
            o.secs = collected_secs(started_ms, now, o.secs);
            o
        })
        .unwrap_or_default();
    if let Some(s) = live.stats() {
        eprint!("{}", stats_line(Some(&s)));
    }
    drop(live);
    match output {
        Some(p) => match write_export(&p, &text, force) {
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

/// Write the export. Without `force` an existing file is never replaced, also one that appeared
/// during the collection.
fn write_export(path: &std::path::Path, text: &str, force: bool) -> std::io::Result<()> {
    use std::io::Write as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create(force)
        .truncate(force)
        .create_new(!force)
        .open(path)?
        .write_all(text.as_bytes())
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

/// The error to tell the user about: the first failure only, later ones stay quiet.
#[cfg(windows)]
fn first_failure<E>(result: Result<(), E>, failed: &mut bool) -> Option<E> {
    let e = result.err()?;
    (!std::mem::replace(failed, true)).then_some(e)
}

/// True once `--duration` (0: no limit) has passed.
#[cfg(windows)]
fn duration_over(duration: u64, elapsed: Duration) -> bool {
    duration != 0 && elapsed >= Duration::from_secs(duration)
}

/// The ticks of `watch`: run `tick`, which returns the time watched so far, then pause, until
/// `stop` is set or `duration` is over.
#[cfg(windows)]
fn every_tick(
    duration: u64,
    pause: Duration,
    stop: &std::sync::atomic::AtomicBool,
    mut tick: impl FnMut() -> Duration,
) {
    while !stop.load(std::sync::atomic::Ordering::SeqCst) {
        if duration_over(duration, tick()) {
            break;
        }
        let _ = sleep_unless_stopped(pause, stop);
    }
}

/// The performance counters behind the alert presets.
#[cfg(windows)]
struct PresetSampler {
    disks: diskwatch_pdh::Sampler,
    /// Free space per drive letter; `None` without the `LogicalDisk` counters.
    volumes: Option<diskwatch_pdh::VolumeSampler>,
    watch: diskwatch_core::watch_presets::PresetWatch,
    failed: bool,
}

#[cfg(windows)]
impl PresetSampler {
    /// `Ok(None)` when no rule is on.
    fn start(
        rules: diskwatch_core::watch_presets::PresetRules,
    ) -> Result<Option<Self>, diskwatch_pdh::PdhError> {
        if rules.is_empty() {
            return Ok(None);
        }
        let mut disks = diskwatch_pdh::Sampler::new()?;
        let _ = disks.sample(); // rate counters need two collections
        let volumes = match diskwatch_pdh::VolumeSampler::new() {
            Ok(mut v) => {
                let _ = v.sample();
                Some(v)
            }
            Err(e) => {
                eprintln!("per-volume counters unavailable, no free-space alerts: {e}");
                None
            }
        };
        Ok(Some(Self {
            disks,
            volumes,
            watch: diskwatch_core::watch_presets::PresetWatch::new(rules),
            failed: false,
        }))
    }

    fn tick(&mut self, now_ms: u64) -> Vec<diskwatch_core::watch::Alert> {
        let disks = match self.disks.sample() {
            Ok(d) => d,
            Err(e) => {
                if !self.failed {
                    report_error(&format!("cannot read the disk counters: {e}"));
                    self.failed = true;
                }
                return Vec::new();
            }
        };
        let volumes = self
            .volumes
            .as_mut()
            .and_then(|v| v.sample().ok())
            .unwrap_or_default();
        self.watch
            .observe(now_ms, &diskwatch::presets::reading(&disks, &volumes))
    }
}

#[cfg(windows)]
fn watch(
    duration: u64,
    min_severity: diskwatch_core::report::Severity,
    log: Option<diskwatch_core::alert_log::AlertLog>,
    cfg: diskwatch_core::watch::WatchConfig,
    rules: diskwatch_core::watch_presets::PresetRules,
) -> i32 {
    use diskwatch::live::{now_ms, Live};
    use diskwatch::monitor::{watch_tick, SizeCache};
    use diskwatch::render::{alert_text, clock_utc};
    use diskwatch_core::watch::Watchdog;
    use diskwatch_etw::services::ServiceLabeler;
    use std::io::Write;
    use std::time::Instant;
    let stop = install_ctrlc();
    let live = match Live::start(Config::default()) {
        Ok(l) => l,
        Err(e) => {
            report_live_error(&e);
            return 1;
        }
    };
    // Performance counters are only read when a preset asked for them.
    let mut presets = match PresetSampler::start(rules) {
        Ok(p) => p,
        Err(e) => {
            report_error(&e);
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
    // One tick per second.
    every_tick(duration, Duration::from_secs(1), &stop, || {
        watch_tick(&live, &mut watchdog, &labeler, &sizes);
        let mut new = watchdog.take_new();
        if let Some(p) = &mut presets {
            new.extend(p.tick(now_ms()));
        }
        if let Some(l) = &log {
            // The log keeps every new alert, whatever `--min-severity` shows on screen.
            if let Some(e) = first_failure(l.record(&new), &mut log_failed) {
                eprintln!("cannot write the alert log {}: {e}", l.path().display());
                diskwatch_core::error_log::log_error(
                    "cli",
                    &format!("cannot write the alert log: {e}"),
                );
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
            let of_presets = presets.as_ref().map_or(0, |p| p.watch.active());
            eprintln!(
                "watching... {} active alerts",
                watchdog.alerts().len().saturating_add(of_presets)
            );
            next_status = next_status.saturating_add(Duration::from_secs(WATCH_STATUS_SECS));
        }
        elapsed
    });
    drop(live);
    0
}

/// The state `tui` starts in: the views its flags asked for.
#[cfg(windows)]
fn tui_app(active_only: bool, cumulative: bool) -> diskwatch::tui::App {
    diskwatch::tui::App {
        active_only,
        totals: cumulative,
        ..diskwatch::tui::App::default()
    }
}

#[cfg(windows)]
fn collector(args: diskwatch_ipc::collector::proto::LaunchArgs) -> i32 {
    use diskwatch::collector;
    if !collector::harden_dll_search() {
        eprintln!("diskwatch collector: cannot restrict the DLL search path");
        return exit_code(diskwatch_ipc::collector::proto::ExitReason::Setup.code());
    }
    exit_code(collector::run(&args))
}

#[cfg(windows)]
fn exit_code(code: u32) -> i32 {
    i32::try_from(code).unwrap_or(1)
}

/// The helper is only started from a real terminal: never by a script or a pipe, which could
/// not read the warning (and would leave a Windows prompt nobody expects).
#[cfg(windows)]
fn may_start_helper(input_is_terminal: bool, output_is_terminal: bool) -> bool {
    input_is_terminal && output_is_terminal
}

/// `tui --connect-collector`: a view that never needs administrator rights itself.
#[cfg(windows)]
fn connect_helper(
    totals: Option<std::sync::Arc<std::sync::Mutex<diskwatch::cumulative::Cumulative>>>,
) -> Result<diskwatch::live::Live, i32> {
    use diskwatch::live::{HelperPlan, Live};
    use std::io::IsTerminal;
    if !may_start_helper(
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
    ) {
        eprintln!("--connect-collector needs an interactive terminal");
        return Err(2);
    }
    let rows = diskwatch::cumulative::row_observer(totals);
    HelperPlan::elevated()
        .and_then(|plan| Live::connect(Config::default(), plan, rows))
        .map_err(|e| {
            report_error(&format!("cannot prepare the administrator helper: {e}"));
            1
        })
}

#[cfg(windows)]
fn tui(active_only: bool, cumulative: bool, connect_collector: bool) -> i32 {
    use diskwatch::live::{LabelWatch, Live, LiveOptions};
    // Closing the console kills the process without destructors: stop the trace there.
    stop_traces_on_console_end();
    let (totals, observer) = totals_observer(cumulative);
    let started = if connect_collector {
        connect_helper(totals.clone())
    } else {
        Live::start_observed(Config::default(), LiveOptions::default(), observer).map_err(|e| {
            report_live_error(&e);
            1
        })
    };
    let live = match started {
        Ok(l) => l,
        Err(code) => return code,
    };
    let labels = LabelWatch::start();
    // The TUI reads keys itself (raw mode), so Ctrl+C arrives as a key; it quits, as `q` does.
    let app = tui_app(active_only, cumulative);
    let result = diskwatch::tui::run(&live, &|| labels.current(), app, totals);
    drop(live);
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("terminal error: {e}");
            1
        }
    }
}

/// `diskwatch update`: see `update::check` and `update::install`.
#[cfg(windows)]
fn update_command(
    from: &str,
    install: bool,
    approve: &[String],
    wait_pid: Option<u32>,
    relaunch_lang: Option<&str>,
) -> i32 {
    use diskwatch::update;
    let fail = |text: &str| {
        eprintln!("diskwatch update: {text}");
        1
    };
    let folder = match update::usable_folder(from) {
        Ok(f) => f,
        Err(e) => return fail(&e),
    };
    let Some(dest) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
    else {
        return fail("cannot tell where this program is installed");
    };
    if !install {
        return match update::check(&folder, &dest) {
            Err(e) => fail(&e),
            Ok(None) => {
                println!("no newer build in {}", folder.display());
                0
            }
            Ok(Some(c)) => {
                println!("a newer build is in {}:", folder.display());
                for p in &c.parts {
                    println!("  {} {} {} bytes", p.name, p.sha256, p.bytes);
                }
                println!("install it with: diskwatch update --from <folder> --install --approve <name=sha256> ...");
                0
            }
        };
    }
    let mut approved = Vec::new();
    for text in approve {
        match update::parse_approval(text) {
            Ok(a) => approved.push(a),
            Err(e) => return fail(&e),
        }
    }
    if let Some(pid) = wait_pid {
        if !update::wait_for_exit(pid, 60_000) {
            return fail("the running window did not close in time; nothing was changed");
        }
    }
    let relaunch = |lang: &str| {
        let gui = dest.join("diskwatch-gui.exe");
        std::process::Command::new(&gui)
            .args(["--lang", lang])
            .spawn()
            .map(drop)
            .map_err(|e| format!("{} did not start: {e}", gui.display()))
    };
    match update::install(&folder, &dest, &approved) {
        Err(e) => {
            // The window has closed and nobody reads this console: keep the reason and bring
            // the installed build back.
            report_error(&format!("diskwatch update: {e}"));
            if let Some(Err(e)) = relaunch_lang.map(relaunch) {
                report_error(&format!("diskwatch update: {e}"));
            }
            return 1;
        }
        Ok(written) => {
            for p in written {
                println!("installed {}", p.display());
            }
        }
    }
    if let Some(Err(e)) = relaunch_lang.map(relaunch) {
        return fail(&format!("installed, but {e}"));
    }
    0
}

fn mcp(
    allow_full_paths: bool,
    hide_process_names: bool,
    no_bridge: bool,
    disk_io: bool,
    choice: ProfileChoice,
) -> i32 {
    use diskwatch::bridge_source::ChainSource;
    use diskwatch_mcp::{serve, ServerOptions};
    stop_traces_on_console_end();
    // stdout carries only protocol messages; anything human goes to stderr.
    let profile = resolve_profile_live(choice);
    eprintln!(
        "diskwatch mcp: profile: {} ({})",
        profile.name(),
        choice.name()
    );
    let source =
        ChainSource::new(!no_bridge, profile).with_live_options(live_options(disk_io, Level::File));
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

    #[cfg(windows)]
    #[test]
    fn the_gap_line_goes_with_file_level_rows_only() {
        assert!(shows_gap(true, Level::File));
        assert!(!shows_gap(true, Level::Disk));
        assert!(!shows_gap(false, Level::File));
        assert!(!shows_gap(false, Level::Disk));
    }

    #[cfg(windows)]
    #[test]
    fn live_options_follow_the_switch_and_the_level() {
        for disk_io in [false, true] {
            for (level, physical) in [(Level::File, false), (Level::Disk, true)] {
                let o = live_options(disk_io, level);
                assert_eq!((o.disk_io, o.physical_level), (disk_io, physical));
            }
        }
    }
    use diskwatch_core::profile::Profile;
    #[cfg(windows)]
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Set in the child process of `a_reported_error_is_kept_in_the_error_log` only.
    #[cfg(windows)]
    const CHILD_LOG: &str = "DW_CLI_TEST_ERROR_LOG";

    #[cfg(windows)]
    #[test]
    fn child_reports_an_error() {
        let Some(path) = std::env::var_os(CHILD_LOG) else {
            return;
        };
        // process-wide state: this is why it runs in a process of its own
        diskwatch_core::error_log::init(Some(path.into()), "cli");
        report_error(&"the counters are gone");
    }

    #[cfg(windows)]
    #[test]
    fn a_reported_error_is_kept_in_the_error_log() {
        let dir = std::env::temp_dir().join(format!("dw-cli-report-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file = dir.join("errors.jsonl");
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::child_reports_an_error", "--nocapture"])
            .env(CHILD_LOG, &file)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let shown = String::from_utf8_lossy(&out.stderr);
        assert!(shown.contains("the counters are gone"), "{shown}");
        let kept = std::fs::read_to_string(&file).expect("an error log");
        assert!(kept.contains("the counters are gone"), "{kept}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn only_auto_looks_at_the_disks_and_in_order() {
        let labels = || [5, 0, 9, 2].map(|d| (d, String::new())).into();
        assert_eq!(monitored_disks(ProfileChoice::Auto, labels), [0, 2, 5, 9]);
        let fixed = ProfileChoice::Fixed(Profile::Nvme);
        let none = monitored_disks(fixed, || panic!("a fixed profile lists no disk"));
        assert!(none.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn a_fixed_profile_is_taken_as_asked() {
        for p in Profile::ALL {
            assert_eq!(resolve_profile_live(ProfileChoice::Fixed(p)), p);
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_sleep_ends_with_the_time_or_with_the_stop_flag() {
        let stop = AtomicBool::new(false);
        let begun = std::time::Instant::now();
        assert!(sleep_unless_stopped(Duration::from_millis(30), &stop));
        assert!(begun.elapsed() >= Duration::from_millis(30));
        stop.store(true, Ordering::SeqCst);
        assert!(!sleep_unless_stopped(Duration::from_secs(60), &stop));
    }

    /// The blocks `refresh_loop` showed; the wait gives up after ten, so a loop that does not
    /// end on its own still ends.
    #[cfg(windows)]
    fn shown(iterations: u64, stop: &AtomicBool) -> u32 {
        let (mut waits, mut shows) = (0, 0);
        let wait = || {
            waits += 1;
            waits <= 10
        };
        refresh_loop(iterations, stop, wait, || shows += 1);
        shows
    }

    #[cfg(windows)]
    #[test]
    fn top_refreshes_as_often_as_asked() {
        let run = AtomicBool::new(false);
        assert_eq!(shown(1, &run), 1);
        assert_eq!(shown(3, &run), 3);
        assert_eq!(
            shown(0, &run),
            10,
            "no limit: only the interruption ends it"
        );
        assert_eq!(shown(0, &AtomicBool::new(true)), 0);
    }

    #[cfg(windows)]
    #[test]
    fn the_watch_duration_is_over_at_its_last_second_and_zero_never_is() {
        let s = Duration::from_secs;
        assert!(!duration_over(0, s(0)));
        assert!(!duration_over(0, s(1_000_000)));
        assert!(!duration_over(5, s(5) - Duration::from_nanos(1)));
        assert!(duration_over(5, s(5)));
        assert!(duration_over(5, s(6)));
    }

    /// The ticks of a watch whose clock moves one second a tick; it is stopped at the tenth.
    #[cfg(windows)]
    fn ticks(duration: u64, stopped: bool) -> u64 {
        let stop = AtomicBool::new(stopped);
        let mut n = 0;
        every_tick(duration, Duration::ZERO, &stop, || {
            n += 1;
            if n == 10 {
                stop.store(true, Ordering::SeqCst);
            }
            Duration::from_secs(n)
        });
        n
    }

    #[cfg(windows)]
    #[test]
    fn watch_ticks_until_its_duration_or_a_stop() {
        assert_eq!(ticks(3, false), 3);
        assert_eq!(ticks(0, false), 10);
        assert_eq!(ticks(0, true), 0);
    }

    #[cfg(windows)]
    #[test]
    fn only_the_first_failure_is_told() {
        let mut failed = false;
        assert_eq!(first_failure::<&str>(Ok(()), &mut failed), None);
        assert!(!failed);
        assert_eq!(first_failure(Err("full"), &mut failed), Some("full"));
        assert_eq!(first_failure(Err("full"), &mut failed), None);
        assert_eq!(first_failure::<&str>(Ok(()), &mut failed), None);
        assert_eq!(first_failure(Err("gone"), &mut failed), None);
    }

    #[cfg(windows)]
    #[test]
    fn the_alert_log_goes_where_asked_unless_it_is_off() {
        let path = std::env::temp_dir().join("dw-cli-never-written.jsonl");
        let log = alert_log(Some(path.clone()), false, false).expect("a log");
        assert_eq!(log.path(), path);
        assert!(alert_log(Some(path), true, false).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn an_interrupted_export_covers_only_the_collected_seconds() {
        // started late in second 10, stopped early in second 13: four buckets
        assert_eq!(collected_secs(10_900, 13_200, 60), 4);
        assert_eq!(collected_secs(10_900, 10_950, 60), 1);
        // a full run stays as asked, and a clock that stepped back gives one second
        assert_eq!(collected_secs(10_900, 20_900, 10), 10);
        assert_eq!(collected_secs(20_000, 10_000, 10), 1);
    }

    #[cfg(windows)]
    #[test]
    fn top_keeps_the_history_of_its_window() {
        assert_eq!(top_config(3600).history_secs, 3602);
        assert_eq!(top_config(60).history_secs, 62);
        assert_eq!(top_config(1).history_secs, 10);
    }

    #[cfg(windows)]
    #[test]
    fn export_keeps_as_much_history_as_it_collects() {
        assert_eq!(export_config(900).history_secs, 900);
        assert_eq!(export_config(0).history_secs, 1);
    }

    #[test]
    fn only_the_helper_and_a_refusal_leave_no_error_log() {
        let other = Cmd::Version;
        assert!(wants_error_log(false, &other));
        assert!(!wants_error_log(true, &other));
        let helper = Cmd::Collector {
            pipe_id: "0".repeat(32),
            client_pid: 1,
            client_start: 1,
        };
        assert!(!wants_error_log(false, &helper));
        assert!(!wants_error_log(true, &helper));
    }

    // ---- stats line (D70): what could not be put on a disk is said under it ----

    #[cfg(windows)]
    #[test]
    fn the_stats_line_adds_the_not_attributable_note_only_when_something_was_counted() {
        use diskwatch_etw::session::CollectorStats;
        assert_eq!(stats_line(None), "");
        let mut s = CollectorStats {
            etw_lost: Some(4),
            backpressure_drops: 3,
            ..CollectorStats::default()
        };
        s.decode.unnamed = 2;
        let plain = "[lost by ETW: 4  dropped (slow consumer): 3  unnamed: 2  unmapped: 0]\n";
        assert_eq!(stats_line(Some(&s)), plain);
        s.decode.unmapped = 1;
        s.decode
            .not_attributable
            .add(diskwatch_core::VolumeKind::Network, 2048);
        assert_eq!(
            stats_line(Some(&s)),
            "[lost by ETW: 4  dropped (slow consumer): 3  unnamed: 2  unmapped: 1]\n\
             [not attributable: network 1 event (2.0 KB)]\n"
        );
        s.rundown = Some(0);
        s.name_evictions = 2;
        s.decode.unnamed_bytes = 2048;
        s.decode.unnamed_after_clear = 1;
        s.decode.startup_names = 40;
        s.decode.rundown_lists = 3;
        s.decode.rundown_names_added = 50;
        assert!(stats_line(Some(&s)).ends_with(
            "[names: 2.0 KB unnamed (1 events after the name table first dropped names)  name table drops: 2  names in the first 5 s: 40  rundown request: accepted  system rundown: off  rundown lists: 3  names added by rundown: 50]\n"
        ));
        s.rundown = Some(87);
        assert!(stats_line(Some(&s)).contains("rundown request: failed (87)  system"));
        assert!(!stats_line(Some(&s)).contains("by process"));
        let row = |name: &str, events, bytes| diskwatch_etw::decode::UnnamedProcess {
            process: name.into(),
            events,
            bytes,
            kinds: diskwatch_etw::decode::UnnamedKinds {
                writes: 1,
                paging: 2,
                no_flags: 3,
                no_key: 4,
                key_named_before: 5,
                key_named_after: 6,
                key_deleted: 7,
                key_named_by_delete: 10,
                key_delete_unwatched: 11,
                other_thread: 8,
                unknown_thread: 9,
            },
        };
        s.unnamed_processes = vec![row("a.exe", 3, 2048), row("b.exe", 1, 10)];
        let parts = "writes 1 B, paging 2 B, no flags 3 B, no file key 4 B, key named before 5 B, key named after 6 B, key deleted 7 B, key got a name delete later 10 B, no longer watched for a name delete (memory limit) 11 B, thread of another process 8 B, thread unknown 9 B";
        assert!(stats_line(Some(&s)).ends_with(&format!(
            "[unnamed by process: a.exe 2.0 KB (3 events; {parts}); b.exe 10 B (1 events; {parts})]\n"
        )));
    }

    // ---- export flags (D68): paths and history are chosen, never implied ----

    #[test]
    fn an_export_replaces_a_file_only_with_force() {
        let path =
            std::env::temp_dir().join(format!("diskwatch-export-force-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&path);
        write_export(&path, "first", false).unwrap();
        assert!(write_export(&path, "second", false).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "first");
        write_export(&path, "2", true).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "2");
        std::fs::remove_file(&path).unwrap();
        // --force means nothing without a file to replace
        assert!(Cli::try_parse_from(["diskwatch", "export", "--force"]).is_err());
    }

    fn export_of(args: &[&str]) -> Result<(bool, bool), clap::Error> {
        match Cli::try_parse_from(args)?.command {
            Cmd::Export {
                include_paths,
                summary,
                ..
            } => Ok((include_paths, summary)),
            _ => panic!("not export"),
        }
    }

    #[test]
    fn export_drops_paths_and_keeps_history_unless_asked() {
        assert_eq!(export_of(&["diskwatch", "export"]).unwrap(), (false, false));
        assert_eq!(
            export_of(&["diskwatch", "export", "--include-paths"]).unwrap(),
            (true, false)
        );
        assert_eq!(
            export_of(&["diskwatch", "export", "--summary"]).unwrap(),
            (false, true)
        );
        assert_eq!(
            export_of(&["diskwatch", "export", "--summary", "--include-paths"]).unwrap(),
            (true, true)
        );
        // the old spelling of a path flag does not exist: no silent aliases
        assert!(export_of(&["diskwatch", "export", "--paths"]).is_err());
    }

    // ---- unified filter flags (D69) ----

    fn filter_of(args: &[&str]) -> Result<Filter, clap::Error> {
        match Cli::try_parse_from(args)?.command {
            Cmd::Export { filters, .. } | Cmd::Top { filters, .. } => Ok(filter(filters)),
            _ => panic!("no filters"),
        }
    }

    #[test]
    fn filter_flag_works_on_top_and_export() {
        for cmd in ["export", "top"] {
            let f = filter_of(&["diskwatch", cmd, "--filter", "pid=7 pname~chr"]).unwrap();
            assert!(f.matches_process(7, "Chrome.exe"), "{cmd}");
            assert!(!f.matches_process(8, "Chrome.exe"), "{cmd}");
            assert!(!f.matches_process(7, "x.exe"), "{cmd}");
            assert!(filter_of(&["diskwatch", cmd]).unwrap().is_empty());
        }
    }

    #[test]
    fn a_malformed_filter_is_a_usage_error_naming_the_term() {
        for cmd in ["export", "top"] {
            let e = match filter_of(&["diskwatch", cmd, "--filter", "pid=1 size~2"]) {
                Err(e) => e,
                Ok(_) => panic!("accepted"),
            };
            assert_eq!(e.exit_code(), 2);
            let m = e.to_string();
            assert!(m.contains("invalid filter") && m.contains("term 2"), "{m}");
        }
        assert!(filter_of(&["diskwatch", "top", "--filter", "pid=abc"]).is_err());
        assert!(filter_of(&["diskwatch", "top", "--filter", "\"open"]).is_err());
        let long = "a".repeat(5000);
        assert!(filter_of(&["diskwatch", "top", "--filter", &long]).is_err());
    }

    #[test]
    fn legacy_process_and_path_flags_still_work_and_combine_with_filter() {
        let f = filter_of(&["diskwatch", "top", "--process", "chrome"]).unwrap();
        assert!(f.matches_process(1, "Chrome.exe") && !f.matches_process(1, "x"));
        let f = filter_of(&["diskwatch", "export", "--path", "Cache"]).unwrap();
        assert!(f.matches_file(r"C:\a\cache\x", 1, "x") && !f.matches_file(r"C:\a", 1, "x"));
        // a literal `=` or space is text for the old flags, not syntax
        let f = filter_of(&["diskwatch", "top", "--process", "a=b c"]).unwrap();
        assert!(f.matches_process(1, "xa=b cx"));
        // all three together: every one must hold
        let f = filter_of(&[
            "diskwatch",
            "top",
            "--process",
            "chrome",
            "--path",
            "cache",
            "--filter",
            "pid=3 pid=4",
        ])
        .unwrap();
        assert!(f.matches_file(r"C:\Cache\x", 4, "chrome.exe"));
        assert!(!f.matches_file(r"C:\Cache\x", 5, "chrome.exe"));
        assert!(!f.matches_file(r"C:\Cache\x", 4, "other.exe"));
        assert!(!f.matches_file(r"C:\other\x", 4, "chrome.exe"));
        let e = filter_of(&[
            "diskwatch",
            "top",
            "--process",
            &"a".repeat(diskwatch_core::filter::MAX_VALUE_LEN + 1),
        ]);
        assert!(e.is_err());
        assert!(e.err().unwrap().to_string().contains("--process"));
    }

    #[test]
    fn export_args_reach_every_option() {
        let a = ExportArgs {
            seconds: 7,
            top: 3,
            by: SortBy::Iops,
            filter: parse_filter("pname~p").unwrap(),
            disk: Some(2),
            volume: Some("D:".into()),
            include_paths: true,
            summary: true,
        };
        let o = a.options(1234);
        assert_eq!((o.now_ms, o.secs, o.top, o.disk), (1234, 7, 3, Some(2)));
        assert_eq!(o.by, SortBy::Iops);
        assert!(o.filter.matches_process(1, "xpx"));
        assert!(!o.filter.matches_process(1, "x"));
        assert_eq!(o.volume.as_deref(), Some("D:"));
        assert!(o.include_paths && o.summary);
        let b = ExportArgs {
            seconds: 1,
            top: 1,
            by: SortBy::Bytes,
            filter: Filter::default(),
            disk: None,
            volume: None,
            include_paths: false,
            summary: false,
        };
        let o = b.options(0);
        assert!(!o.include_paths && !o.summary);
    }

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

    // ---- reconcile flags (D67): opt-in, and DiskIo only together with --reconcile ----

    fn reconcile_of(args: &[&str]) -> Result<(bool, bool), clap::Error> {
        let cli = Cli::try_parse_from(args)?;
        match cli.command {
            Cmd::Top { reconcile, .. } | Cmd::Disks { reconcile, .. } => {
                Ok((reconcile.reconcile, reconcile.disk_io))
            }
            _ => panic!("not a reconcile command"),
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_disk_level_that_cannot_start_is_refused_with_the_reason() {
        use diskwatch_etw::session::{DiskStatus, DiskUnavailable};
        let gone = DiskStatus::Unavailable(DiskUnavailable::NoFreeLogger);
        let r = disk_refusal(Level::Disk, false, gone).expect("refused");
        assert!(r.fatal);
        assert!(r.text.contains("system logger is in use"), "{}", r.text);
        assert!(r.text.contains("--level file"), "{}", r.text);
        // the file level goes on, and says what --disk-io will not get
        let r = disk_refusal(Level::File, true, gone).expect("told");
        assert!(!r.fatal);
        assert!(r.text.contains("sampled"), "{}", r.text);
        assert!(disk_refusal(Level::File, false, gone).is_none());
        assert!(disk_refusal(Level::Disk, false, DiskStatus::Off).is_none());
    }

    /// Counters that saw 10 MB in one second at 20 s.
    #[cfg(windows)]
    fn busy_counters() -> diskwatch::reconcile::PdhRecorder {
        let rec = diskwatch::reconcile::PdhRecorder::offline();
        rec.feed(
            20_000,
            &[diskwatch_pdh::DiskSample {
                disk: 0,
                volumes: Vec::new(),
                read_bytes_per_sec: 0.0,
                write_bytes_per_sec: 10_000_000.0,
                queue_length: 0.0,
                sec_per_transfer: 0.0,
                active_percent: None,
            }],
        );
        rec
    }

    #[cfg(windows)]
    #[test]
    fn the_disk_footer_counts_the_events_and_warns_about_a_silent_disk_trace() {
        use diskwatch_etw::session::{DiskActivity, DiskStatus};
        let quiet = DiskStatus::Running(DiskActivity {
            started_ms: 1_000,
            last_event_ms: None,
            events: 0,
        });
        let busy = busy_counters();
        let text = disk_footer(Level::Disk, quiet, Some(3), Some(&busy), 31_000);
        assert!(
            text.starts_with("[disk events: 0  last: never  lost in the disk session: 3]\n"),
            "{text}"
        );
        assert!(text.contains("WARNING"), "{text}");
        assert!(text.contains("for 30 s"), "{text}");
        assert!(text.contains("--level file"), "{text}");
        // the file level with --disk-io: its measured bytes are wrong
        let text = disk_footer(Level::File, quiet, None, Some(&busy_counters()), 31_000);
        assert!(text.contains("do not trust"), "{text}");
        // idle counters, and none at all
        let idle = diskwatch::reconcile::PdhRecorder::offline();
        for counters in [Some(&idle), None] {
            let text = disk_footer(Level::Disk, quiet, None, counters, 31_000);
            assert!(!text.contains("WARNING"), "{text}");
        }
        let live = DiskStatus::Running(DiskActivity {
            started_ms: 1_000,
            last_event_ms: Some(29_000),
            events: 7,
        });
        assert_eq!(
            disk_footer(Level::File, live, None, Some(&busy_counters()), 31_000),
            "[disk events: 7  last: 2 s ago  lost in the disk session: ?]\n"
        );
        assert_eq!(disk_footer(Level::Disk, DiskStatus::Off, None, None, 1), "");
    }

    #[cfg(windows)]
    #[test]
    fn the_disk_footer_says_when_the_disk_trace_ended() {
        use diskwatch_etw::session::{DiskStatus, DiskUnavailable};
        let ended = DiskStatus::Unavailable(DiskUnavailable::Stopped);
        let text = disk_footer(Level::Disk, ended, None, None, 1);
        assert!(text.starts_with("WARNING"), "{text}");
        assert!(text.contains("--level file"), "{text}");
        let text = disk_footer(Level::File, ended, None, None, 1);
        assert!(text.contains("sampled"), "{text}");
        let never = DiskStatus::Unavailable(DiskUnavailable::Failed);
        assert_eq!(disk_footer(Level::File, never, None, None, 1), "");
    }

    #[cfg(windows)]
    #[test]
    fn the_counters_run_for_the_gap_line_and_for_the_disk_level() {
        assert!(needs_pdh(true, Level::File));
        assert!(needs_pdh(false, Level::Disk));
        assert!(!needs_pdh(false, Level::File));
    }

    #[cfg(windows)]
    #[test]
    fn the_traces_are_stopped_when_the_console_ends_the_process_only() {
        // Ctrl+C 0, Ctrl+Break 1, close 2, logoff 5, shutdown 6
        for (kind, ends) in [(0, false), (1, false), (2, true), (5, true), (6, true)] {
            let mut stopped = false;
            on_console_end(kind, || stopped = true);
            assert_eq!(stopped, ends, "{kind}");
        }
    }

    #[test]
    fn reconcile_and_disk_io_are_off_by_default() {
        assert_eq!(reconcile_of(&["diskwatch", "top"]).unwrap(), (false, false));
        assert_eq!(
            reconcile_of(&["diskwatch", "disks"]).unwrap(),
            (false, false)
        );
    }

    #[test]
    fn reconcile_alone_does_not_turn_disk_io_on() {
        for cmd in ["top", "disks"] {
            assert_eq!(
                reconcile_of(&["diskwatch", cmd, "--reconcile"]).unwrap(),
                (true, false)
            );
            assert_eq!(
                reconcile_of(&["diskwatch", cmd, "--reconcile", "--disk-io"]).unwrap(),
                (true, true)
            );
        }
    }

    #[test]
    fn disk_io_and_the_disks_window_need_reconcile() {
        for cmd in ["top", "disks"] {
            let e = reconcile_of(&["diskwatch", cmd, "--disk-io"]).unwrap_err();
            assert_eq!(e.exit_code(), 2, "{cmd}");
        }
        let e = reconcile_of(&["diskwatch", "disks", "--window", "3"]).unwrap_err();
        assert_eq!(e.exit_code(), 2);
        assert!(reconcile_of(&["diskwatch", "disks", "--reconcile", "--window", "3"]).is_ok());
    }

    #[test]
    fn update_installs_only_what_is_approved() {
        let h = "0".repeat(64);
        let parse = |args: &[&str]| Cli::try_parse_from([&["diskwatch", "update"], args].concat());
        assert!(parse(&["--from", r"D:uild"]).is_ok());
        assert!(
            parse(&["--from", r"D:uild", "--install"]).is_err(),
            "nothing approved"
        );
        let name = format!("diskwatch.exe={h}");
        assert!(parse(&["--from", r"D:uild", "--install", "--approve", &name]).is_ok());
        assert!(
            parse(&["--from", r"D:uild", "--wait-pid", "4"]).is_err(),
            "needs --install"
        );
        assert!(
            parse(&["--install", "--approve", &name]).is_err(),
            "needs --from"
        );
    }

    #[test]
    fn mcp_disk_io_is_a_plain_opt_in_flag() {
        let on = |args: &[&str]| match Cli::try_parse_from(args).unwrap().command {
            Cmd::Mcp { disk_io, .. } => disk_io,
            _ => panic!("not mcp"),
        };
        assert!(!on(&["diskwatch", "mcp"]));
        assert!(on(&["diskwatch", "mcp", "--disk-io"]));
    }

    // ---- D72: top / tui flags, run, watch presets ----

    fn top_of(args: &[&str]) -> Result<(u64, Duration, bool, bool), clap::Error> {
        match Cli::try_parse_from(args)?.command {
            Cmd::Top {
                iterations,
                interval,
                active_only,
                cumulative,
                ..
            } => Ok((iterations, interval, active_only, cumulative)),
            _ => panic!("not top"),
        }
    }

    #[test]
    fn top_views_are_off_by_default_and_the_short_flags_are_the_long_ones() {
        let one = Duration::from_secs(1);
        assert_eq!(
            top_of(&["diskwatch", "top"]).unwrap(),
            (0, one, false, false)
        );
        let long = top_of(&["diskwatch", "top", "--iterations", "3", "--interval", "2s"]).unwrap();
        let short = top_of(&["diskwatch", "top", "-n", "3", "-d", "2s"]).unwrap();
        assert_eq!(long, short);
        assert_eq!(short, (3, Duration::from_secs(2), false, false));
        assert_eq!(
            top_of(&["diskwatch", "top", "--active-only"]).unwrap(),
            (0, one, true, false)
        );
        assert_eq!(
            top_of(&["diskwatch", "top", "--cumulative"]).unwrap(),
            (0, one, false, true)
        );
        // one flag, two spellings: giving both is a repeat, not a second setting
        assert!(top_of(&["diskwatch", "top", "-n", "1", "--iterations", "2"]).is_err());
        assert!(top_of(&["diskwatch", "top", "-d", "0"]).is_err());
    }

    #[test]
    fn tui_views_are_off_by_default() {
        let of = |args: &[&str]| match Cli::try_parse_from(args).unwrap().command {
            Cmd::Tui {
                active_only,
                cumulative,
                connect_collector,
            } => (active_only, cumulative, connect_collector),
            _ => panic!("not tui"),
        };
        assert_eq!(of(&["diskwatch", "tui"]), (false, false, false));
        assert_eq!(
            of(&["diskwatch", "tui", "--active-only"]),
            (true, false, false)
        );
        assert_eq!(
            of(&["diskwatch", "tui", "--cumulative"]),
            (false, true, false)
        );
        assert_eq!(
            of(&["diskwatch", "tui", "--connect-collector"]),
            (false, false, true)
        );
    }

    #[test]
    fn the_collector_needs_the_pipe_and_both_facts_about_its_client() {
        let id = "0123456789abcdef0123456789abcdef";
        let all = [
            ["--pipe-id", id],
            ["--client-pid", "42"],
            ["--client-start", "133000000000000000"],
        ];
        let with = |pairs: &[[&str; 2]]| {
            let mut args = vec!["diskwatch", "collector"];
            args.extend(pairs.iter().flatten());
            Cli::try_parse_from(args).map(|c| c.command)
        };
        let Ok(Cmd::Collector {
            pipe_id,
            client_pid,
            client_start,
        }) = with(&all)
        else {
            panic!("not the collector");
        };
        assert_eq!(
            (pipe_id.as_str(), client_pid, client_start),
            (id, 42, 133_000_000_000_000_000)
        );
        for missing in 0..all.len() {
            let mut some = all.to_vec();
            some.remove(missing);
            assert!(with(&some).is_err(), "{missing}");
        }
        assert!(with(&[]).is_err(), "there is no unpinned mode");
        for bad in [
            ["--pipe-id", "x"],
            ["--client-pid", "-1"],
            ["--client-pid", "4294967296"],
            ["--client-start", "now"],
        ] {
            let mut args = all.to_vec();
            for a in args.iter_mut().filter(|a| a[0] == bad[0]) {
                *a = bad;
            }
            assert!(with(&args).is_err(), "{bad:?}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn the_helper_is_only_started_from_a_terminal() {
        assert!(may_start_helper(true, true));
        assert!(!may_start_helper(false, true));
        assert!(!may_start_helper(true, false));
        assert!(!may_start_helper(false, false));
    }

    #[test]
    fn run_takes_everything_after_the_separator_untouched() {
        let of = |args: &[&str]| match Cli::try_parse_from(args)?.command {
            Cmd::Run { count, command } => Ok::<_, clap::Error>((count, command)),
            _ => panic!("not run"),
        };
        let (count, command) = of(&[
            "diskwatch",
            "run",
            "--count",
            "3",
            "--",
            "prog",
            "--count",
            "--help",
            "a b",
            "&",
            "--",
        ])
        .unwrap();
        assert_eq!(count, 3);
        assert_eq!(command, ["prog", "--count", "--help", "a b", "&", "--"]);
        assert!(of(&["diskwatch", "run"]).is_err());
        assert!(of(&["diskwatch", "run", "--"]).is_err());
        // without the separator nothing is guessed
        assert!(of(&["diskwatch", "run", "prog"]).is_err());
    }

    fn presets_of(args: &[&str]) -> Result<PresetOpt, clap::Error> {
        match Cli::try_parse_from(args)?.command {
            Cmd::Watch { presets, .. } => Ok(presets),
            _ => panic!("not watch"),
        }
    }

    #[test]
    fn watch_presets_are_opt_in_and_listable() {
        let p = presets_of(&["diskwatch", "watch"]).unwrap();
        assert!(p.names.is_empty() && !p.list_presets);
        assert_eq!(p.overrides(), Overrides::default());
        let p = presets_of(&[
            "diskwatch",
            "watch",
            "--preset",
            "long-queue,busy-disk",
            "--preset",
            "low-free-space",
        ])
        .unwrap();
        assert_eq!(
            p.names,
            [Preset::LongQueue, Preset::BusyDisk, Preset::LowFreeSpace]
        );
        assert!(
            presets_of(&["diskwatch", "watch", "--list-presets"])
                .unwrap()
                .list_presets
        );
        assert!(presets_of(&["diskwatch", "watch", "--preset", "x"]).is_err());
    }

    #[test]
    fn preset_flags_reach_the_overrides() {
        let p = presets_of(&[
            "diskwatch",
            "watch",
            "--min-free-percent",
            "3",
            "--queue-length",
            "7",
            "--busy-percent",
            "55",
            "--sustain-secs",
            "30",
        ])
        .unwrap();
        assert_eq!(
            p.overrides(),
            Overrides {
                min_free_percent: Some(3.0),
                queue_length: Some(7.0),
                busy_percent: Some(55.0),
                sustain_secs: Some(30),
            }
        );
    }

    #[test]
    #[cfg(windows)]
    fn totals_are_only_collected_when_asked_for() {
        assert!(totals_observer(false).0.is_none());
        let (totals, mut observer) = totals_observer(true);
        let totals = totals.expect("totals");
        observer(&diskwatch_core::IoEvent {
            ts_ms: 1,
            disk: 3,
            pid: 1,
            process: std::sync::Arc::from("p"),
            file: None,
            kind: diskwatch_core::IoKind::Read,
            bytes: 9,
            latency_us: None,
            volume: None,
        });
        let t = totals.lock().unwrap();
        let disk = diskwatch::cumulative::Scope::Disk(3);
        assert_eq!(t.totals(disk).read_bytes, 9);
    }

    #[test]
    #[cfg(windows)]
    fn the_tui_starts_with_the_views_the_flags_asked_for() {
        for (active, cumulative) in [(false, false), (true, false), (false, true)] {
            let app = tui_app(active, cumulative);
            assert_eq!((app.active_only, app.totals), (active, cumulative));
        }
    }
}
