//! Checks that an Anthropic API key works with diskwatch's client. Sends ONE small request built
//! from an empty, made-up report: no data from this machine leaves it.
//!
//! PowerShell:  $env:ANTHROPIC_API_KEY = "sk-ant-..." ; cargo run -p diskwatch-ai --example check
//! (the key is read from the environment, never from the command line, never printed)

use diskwatch_ai::{analyze, api_key_from_env, ApiConfig, UreqTransport};
use diskwatch_core::report::{DiskReport, Report};

fn main() {
    let Some(key) = api_key_from_env() else {
        eprintln!(
            "Set the ANTHROPIC_API_KEY environment variable first (it is not read from arguments)."
        );
        std::process::exit(2);
    };
    let mut cfg = ApiConfig::new(key);
    cfg.max_tokens = 200;
    if let Err(e) = cfg.validate() {
        eprintln!("settings: {e}");
        std::process::exit(2);
    }
    // A made-up report: one idle fictional disk.
    let report = Report {
        window_secs: 5,
        disks: vec![DiskReport {
            reconcile: None,
            volumes: Vec::new(),
            disk: 0,
            label: "X:".into(),
            read_bps: 1_000_000.0,
            write_bps: 500_000.0,
            queue: 0.1,
            latency_ms: 1.0,
            active_percent: Some(5.0),
            free_bytes: Some(100),
            total_bytes: Some(200),
            history: vec![(1_000_000.0, 500_000.0); 10],
            top_processes: Vec::new(),
            top_files: Vec::new(),
        }],
        ..Report::default()
    };
    println!("Model: {}   endpoint: {}", cfg.model, cfg.base_url);
    println!("Sending one small request with a made-up report...");
    match analyze(&cfg, &UreqTransport, &report, &[], "en") {
        Ok(text) => {
            println!(
                "OK. The API answered ({} characters). First lines:\n",
                text.chars().count()
            );
            for line in text.lines().take(6) {
                println!("  {line}");
            }
        }
        Err(e) => {
            eprintln!("FAILED: {e:?}");
            std::process::exit(1);
        }
    }
}
