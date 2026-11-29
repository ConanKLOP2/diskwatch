//! `diskwatch` command line.

use clap::{Parser, Subcommand, ValueEnum};
use diskwatch::duration::parse_interval;
use diskwatch::export::{to_csv, to_json, ExportOptions};
use diskwatch::render::{file_table, human_bytes, process_table};
use diskwatch_core::{Config, Filter, SortBy};
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "diskwatch",
    version,
    about = "Per-disk Resource Monitor: which processes and files use which disk"
)]
struct Cli {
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

#[derive(clap::Args)]
struct Filters {
    /// Only processes whose name contains this text (case-insensitive)
    #[arg(long)]
    process: Option<String>,
    /// Only files whose path contains this text (case-insensitive)
    #[arg(long)]
    path: Option<String>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Per-disk totals from performance counters (no administrator rights needed)
    Disks,
    /// Live top processes or files per disk (needs an elevated terminal)
    Top {
        /// Only this disk number (default: every disk, one block each)
        #[arg(long)]
        disk: Option<u32>,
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
    /// MCP server on stdin/stdout so an AI agent can query the disks (local only, no network)
    Mcp {
        /// Let the agent ask for full file paths (default: only drive and extension)
        #[arg(long)]
        allow_full_paths: bool,
        /// Replace process names by process-1, process-2...
        #[arg(long)]
        hide_process_names: bool,
    },
    /// Interactive terminal UI with one tab per disk (needs an elevated terminal)
    Tui,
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

fn main() {
    let cli = Cli::parse();
    let code = run(cli.command);
    std::process::exit(code);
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
        Cmd::Mcp {
            allow_full_paths,
            hide_process_names,
        } => mcp(allow_full_paths, hide_process_names),
        Cmd::Top {
            disk,
            by,
            sort,
            interval,
            window,
            count,
            iterations,
            filters,
        } => top(
            disk,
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
            filters,
        } => export(
            format,
            seconds.clamp(1, 86_400),
            top,
            sort_by(sort),
            output,
            filter(filters),
        ),
    }
}

#[cfg(windows)]
fn disks() -> i32 {
    let mut s = match diskwatch_pdh::Sampler::new() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let _ = s.sample();
    std::thread::sleep(Duration::from_secs(1));
    let rows = match s.sample() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    println!(
        "{:>4}  {:<14} {:>12} {:>12} {:>8} {:>10}",
        "DISK", "VOLUMES", "READ", "WRITE", "QUEUE", "LATENCY"
    );
    for r in rows {
        println!(
            "{:>4}  {:<14} {:>12} {:>12} {:>8.2} {:>8.1} ms",
            r.disk,
            r.volumes.join(" "),
            format!("{}/s", human_bytes(r.read_bytes_per_sec)),
            format!("{}/s", human_bytes(r.write_bytes_per_sec)),
            r.queue_length,
            r.sec_per_transfer * 1000.0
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
    flag
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn top(
    disk: Option<u32>,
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
            eprintln!("{e}");
            return 1;
        }
    };
    let labels = disk_labels();
    let mut n = 0u64;
    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(interval);
        let text = live
            .with(|agg, now| {
                let mut out = String::new();
                for d in agg.disks() {
                    if disk.is_some_and(|x| x != d) {
                        continue;
                    }
                    let t = agg.disk_totals(d, now, window);
                    out.push_str(&format!(
                        "== Disk {d} ({}) read {}/s write {}/s {:.0} IOPS (last {window}s)\n",
                        labels.get(&d).map(String::as_str).unwrap_or("?"),
                        human_bytes(t.counters.read_bytes as f64 / window as f64),
                        human_bytes(t.counters.write_bytes as f64 / window as f64),
                        t.iops()
                    ));
                    match by {
                        By::File => out.push_str(&file_table(
                            &agg.top_files(d, now, window, sort, count, &filter),
                            window,
                            50,
                        )),
                        By::Process => out.push_str(&process_table(
                            &agg.top_processes(d, now, window, sort, count, &filter),
                            window,
                        )),
                    }
                    out.push('\n');
                }
                out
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
fn export(
    format: Format,
    seconds: u64,
    top: usize,
    sort: SortBy,
    output: Option<std::path::PathBuf>,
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
            eprintln!("{e}");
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

#[cfg(windows)]
fn tui() -> i32 {
    use diskwatch::live::{disk_labels, Live};
    let live = match Live::start(Config::default()) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("{e}");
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
fn mcp(allow_full_paths: bool, hide_process_names: bool) -> i32 {
    use diskwatch::monitor::LiveSource;
    use diskwatch_mcp::{serve, ServerOptions};
    // stdout carries only protocol messages; anything human goes to stderr.
    let source = LiveSource::start();
    eprintln!(
        "diskwatch mcp: {}",
        diskwatch_mcp::ReportSource::status(&source)
    );
    let options = ServerOptions {
        allow_full_paths,
        process_names: !hide_process_names,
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
