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
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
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
        let worker = std::thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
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
