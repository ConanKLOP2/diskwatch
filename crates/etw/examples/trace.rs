//! Live check of the ETW collector. Run from an elevated terminal:
//! `cargo run -p diskwatch-etw --example trace -- 10`
//! Prints per-disk totals, the top 3 files of each disk and the collector counters after N seconds.

use diskwatch_core::{Aggregator, Config, Filter, SortBy};
use diskwatch_etw::session::Collector;
use diskwatch_etw::volumes::build_volume_map;
use std::sync::mpsc::sync_channel;
use std::time::{Duration, Instant};

fn main() {
    let secs: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(10);
    let (tx, rx) = sync_channel(100_000);
    let collector = match Collector::start(build_volume_map(), tx) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    let mut agg = Aggregator::new(Config::default());
    let end = Instant::now() + Duration::from_secs(secs);
    let mut last = 0;
    while Instant::now() < end {
        if let Ok(ev) = rx.recv_timeout(Duration::from_millis(200)) {
            last = ev.ts_ms;
            agg.record(&ev);
        }
    }
    let stats = collector.stats();
    for disk in agg.disks() {
        let t = agg.disk_totals(disk, last, secs);
        println!(
            "disk {disk}: {:.0} B/s read+write, {:.1} IOPS",
            t.bytes_per_sec(),
            t.iops()
        );
        for r in agg.top_files(disk, last, secs, SortBy::Bytes, 3, &Filter::default()) {
            println!("  {} B  {}  [{}]", r.counters.bytes(), r.path, r.process);
        }
    }
    println!("{stats:?}");
    if let Err(e) = collector.stop() {
        eprintln!("stop: {e}");
    }
}
