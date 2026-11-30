//! Live collection: ETW collector feeding a shared `Aggregator`, and PDH disk labels.

use diskwatch_core::{Aggregator, Config};
use diskwatch_etw::session::{Collector, CollectorStats, Error};
use diskwatch_etw::volumes::build_volume_map;
use diskwatch_pdh::Sampler;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

pub fn now_ms() -> u64 {
    diskwatch_core::clock::now_ms()
}

/// How often the volume map is rebuilt (USB drive plugged in, drive letter changed).
const VOLUME_REFRESH_MS: u64 = 30_000;

/// True when at least `interval_ms` passed since `last_ms` (a clock step back never fires).
fn refresh_due(last_ms: u64, now_ms: u64, interval_ms: u64) -> bool {
    now_ms.saturating_sub(last_ms) >= interval_ms
}

/// ETW collector plus the thread that drains it into an aggregator (memory only).
pub struct Live {
    agg: Arc<Mutex<Aggregator>>,
    collector: Option<Collector>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Live {
    /// Fails with `Error::NotElevated` when not run as administrator.
    pub fn start(cfg: Config) -> Result<Self, Error> {
        let (tx, rx) = sync_channel(200_000);
        let collector = Collector::start(build_volume_map(), tx)?;
        let agg = Arc::new(Mutex::new(Aggregator::new(cfg)));
        let stop = Arc::new(AtomicBool::new(false));
        let (a, s) = (Arc::clone(&agg), Arc::clone(&stop));
        let volumes = collector.volume_handle();
        let worker = std::thread::spawn(move || {
            let mut last_refresh = now_ms();
            while !s.load(Ordering::Relaxed) {
                // Outside the ETW callback: enumerating volumes can take a while.
                let t = now_ms();
                if refresh_due(last_refresh, t, VOLUME_REFRESH_MS) {
                    last_refresh = t;
                    volumes.set_volumes(build_volume_map());
                }
                if let Ok(ev) = rx.recv_timeout(Duration::from_millis(100)) {
                    if let Ok(mut g) = a.lock() {
                        g.record(&ev);
                    }
                }
            }
        });
        Ok(Self {
            agg,
            collector: Some(collector),
            stop,
            worker: Some(worker),
        })
    }

    /// Run `f` on the aggregator with the current time in milliseconds.
    pub fn with<R>(&self, f: impl FnOnce(&Aggregator, u64) -> R) -> Option<R> {
        let g = self.agg.lock().ok()?;
        Some(f(&g, now_ms()))
    }

    pub fn stats(&self) -> Option<CollectorStats> {
        self.collector.as_ref().map(Collector::stats)
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
        // Stops and deletes the ETW session (Collector::drop does the cleanup too).
        if let Some(c) = self.collector.take() {
            let _ = c.stop();
        }
    }
}

/// `disk number -> "C: D:"` from PDH instance names (needs two samples, ~0.3 s).
pub fn disk_labels() -> HashMap<u32, String> {
    let mut out = HashMap::new();
    if let Ok(mut s) = Sampler::new() {
        let _ = s.sample();
        std::thread::sleep(Duration::from_millis(300));
        if let Ok(rows) = s.sample() {
            for r in rows {
                out.insert(r.disk, r.volumes.join(" "));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_due_fires_only_after_the_interval() {
        assert!(!refresh_due(
            1_000,
            1_000 + VOLUME_REFRESH_MS - 1,
            VOLUME_REFRESH_MS
        ));
        assert!(refresh_due(
            1_000,
            1_000 + VOLUME_REFRESH_MS,
            VOLUME_REFRESH_MS
        ));
        assert!(
            !refresh_due(5_000, 1_000, VOLUME_REFRESH_MS),
            "clock step back"
        );
    }
}
