//! Measurement for D81, run from an elevated terminal: two collectors see the same traffic, one
//! of them seeded with the names of the system logger rundown. Prints numbers only.
//! Usage: `rundown_probe <report file> [seconds]`.

#[cfg(windows)]
fn main() {
    use diskwatch_etw::session::Collector;
    use std::fmt::Write;
    use std::sync::mpsc::sync_channel;
    use std::time::{Duration, Instant};

    let mut args = std::env::args().skip(1);
    let Some(out) = args.next() else { return };
    let secs: u64 = args.next().and_then(|s| s.parse().ok()).unwrap_or(30);
    let mut report = String::new();
    let (tx_a, rx_a) = sync_channel(100_000);
    let (tx_b, rx_b) = sync_channel(100_000);
    let run = || -> Result<String, Box<dyn std::error::Error>> {
        let mut text = String::new();
        // The comparison needs a collector without the automatic seeding.
        diskwatch_etw::rundown::set_enabled(false);
        let volumes = diskwatch_etw::volumes::build_volume_map;
        let plain = Collector::start(volumes(), tx_a)?;
        let seeded = Collector::start(volumes(), tx_b)?;
        seeded.begin_rundown();
        let t = Instant::now();
        let names = diskwatch_etw::rundown::collect_file_names(diskwatch_etw::rundown::RUN)?;
        let _ = writeln!(
            text,
            "rundown: {} names in {} ms",
            names.len(),
            t.elapsed().as_millis()
        );
        if !seeded.seed_names(names) {
            let _ = writeln!(
                text,
                "refused: too many deletions meanwhile, nothing seeded"
            );
        }
        let before = (plain.stats(), seeded.stats());
        let end = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < end {
            while rx_a.try_recv().is_ok() {}
            while rx_b.try_recv().is_ok() {}
            std::thread::sleep(Duration::from_millis(50));
        }
        for (label, c, b) in [
            ("plain ", &plain, &before.0),
            ("seeded", &seeded, &before.1),
        ] {
            let s = c.stats();
            let named = s.decode.attributed.total();
            let _ = writeln!(
                text,
                "{label}: unnamed {} events, {} bytes; attributed {} events, {} bytes; unmapped {}; lost {}",
                s.decode.unnamed - b.decode.unnamed,
                s.decode.unnamed_bytes - b.decode.unnamed_bytes,
                named.events - b.decode.attributed.total().events,
                named.bytes - b.decode.attributed.total().bytes,
                s.decode.unmapped - b.decode.unmapped,
                s.lost_events(),
            );
        }
        Ok(text)
    };
    match run() {
        Ok(t) => report.push_str(&t),
        Err(e) => {
            let _ = writeln!(report, "failed: {e}");
        }
    }
    let _ = std::fs::write(out, report);
}

#[cfg(not(windows))]
fn main() {}
