//! Live collection: ETW collector feeding a shared `Aggregator`, and PDH disk labels.

use diskwatch_core::reconcile::{DiskGap, PhysicalHistory};
use diskwatch_core::{Aggregator, Config, IoEvent};
use diskwatch_etw::session::{Collector, CollectorOptions, CollectorStats, Error};
use diskwatch_etw::volumes::build_volume_map;
use diskwatch_pdh::Sampler;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, TryRecvError};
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

/// What a live session collects beyond the default (D67). Everything is off by default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LiveOptions {
    /// Also trace Kernel-Disk events: the measured physical bytes for the reconcile view.
    pub disk_io: bool,
}

/// A second consumer of the events, see `Live::start_observed`.
pub type Observer = Box<dyn FnMut(&IoEvent) + Send>;

/// ETW collector plus the thread that drains it into an aggregator (memory only).
pub struct Live {
    agg: Arc<Mutex<Aggregator>>,
    /// When collection started and how much the aggregator keeps (for the reconcile window).
    started_ms: u64,
    history_secs: u64,
    collector: Option<Collector>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Live {
    /// Fails with `Error::NotElevated` when not run as administrator.
    pub fn start(cfg: Config) -> Result<Self, Error> {
        Self::start_with(cfg, LiveOptions::default())
    }

    /// `start` with options; the default options give exactly the plain session.
    pub fn start_with(cfg: Config, options: LiveOptions) -> Result<Self, Error> {
        Self::start_observed(cfg, options, Box::new(|_| {}))
    }

    /// `start_with`, plus `observer`: called once for every event, right after the aggregator
    /// recorded it and while it is still locked (so `with` and the observer's own data stay
    /// consistent). The observer must never call back into this `Live`.
    pub fn start_observed(
        cfg: Config,
        options: LiveOptions,
        mut observer: Observer,
    ) -> Result<Self, Error> {
        let (tx, rx) = sync_channel(200_000);
        let collector = Collector::start_with(
            build_volume_map(),
            tx,
            CollectorOptions {
                disk_io: options.disk_io,
            },
        )?;
        let history_secs = cfg.history_secs;
        let agg = Arc::new(Mutex::new(Aggregator::new(cfg)));
        let stop = Arc::new(AtomicBool::new(false));
        let (a, s) = (Arc::clone(&agg), Arc::clone(&stop));
        let volumes = collector.volume_handle();
        let refresh: Arc<dyn Fn() -> _ + Send + Sync> = Arc::new(build_volume_map);
        let worker = std::thread::spawn(move || {
            drain_loop(
                &rx,
                &s,
                &refresh,
                VOLUME_REFRESH_MS,
                now_ms,
                |v| {
                    let _ = volumes.set_volumes(v);
                },
                |ev: IoEvent| {
                    if let Ok(mut g) = a.lock() {
                        g.record(&ev);
                        observer(&ev);
                    }
                },
            );
        });
        Ok(Self {
            agg,
            started_ms: now_ms(),
            history_secs,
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

    /// The Kernel-Disk history, when started with `LiveOptions::disk_io`.
    pub fn physical(&self) -> Option<Arc<Mutex<PhysicalHistory>>> {
        self.collector.as_ref().and_then(Collector::physical)
    }

    /// File-level versus physical bytes of `disk` over the last `window_secs` seconds (D67).
    /// `pdh_history` is the disk's PDH `(read, write)` bytes-per-second history, one entry a
    /// second. `None` when there is nothing to compare yet.
    pub fn gap(&self, disk: u32, window_secs: u64, pdh_history: &[(f64, f64)]) -> Option<DiskGap> {
        self.with(|agg, now| self.gap_in(agg, now, disk, window_secs, pdh_history))
            .flatten()
    }

    /// `gap` for a caller that already holds the aggregator (inside `with`): taking the lock
    /// again would deadlock.
    pub fn gap_in(
        &self,
        agg: &Aggregator,
        now_ms: u64,
        disk: u32,
        window_secs: u64,
        pdh_history: &[(f64, f64)],
    ) -> Option<DiskGap> {
        let physical = self.physical();
        crate::reconcile::gap_at(
            agg,
            self.started_ms,
            self.history_secs,
            now_ms,
            disk,
            window_secs,
            pdh_history,
            physical.as_deref(),
        )
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        // Stops and deletes the ETW session first (Collector::drop does the cleanup too);
        // the worker is joined last so a stuck worker can never keep the session alive.
        let collector = self.collector.take();
        shutdown(&self.stop, self.worker.take(), move || {
            if let Some(c) = collector {
                let _ = c.stop();
            }
        });
    }
}

/// Set the stop flag, run `stop_collector`, and only then join the worker.
fn shutdown(stop: &AtomicBool, worker: Option<JoinHandle<()>>, stop_collector: impl FnOnce()) {
    stop.store(true, Ordering::Relaxed);
    stop_collector();
    if let Some(w) = worker {
        let _ = w.join();
    }
}

/// Drain `rx` until `stop` is set. The volume refresh (blocking syscalls, no timeout) runs on
/// its own detached thread that is only polled here, so a hung refresh never stalls the drain
/// or the shutdown; a stuck refresh thread is leaked on purpose, never joined.
fn drain_loop<E, V: Send + 'static>(
    rx: &Receiver<E>,
    stop: &AtomicBool,
    refresh: &Arc<dyn Fn() -> V + Send + Sync>,
    interval_ms: u64,
    clock: impl Fn() -> u64,
    mut apply: impl FnMut(V),
    mut record: impl FnMut(E),
) {
    let mut last_refresh = clock();
    let mut pending: Option<Receiver<V>> = None;
    while !stop.load(Ordering::Relaxed) {
        if let Some(r) = &pending {
            match r.try_recv() {
                Ok(v) => {
                    apply(v);
                    pending = None;
                }
                Err(TryRecvError::Disconnected) => pending = None,
                Err(TryRecvError::Empty) => {}
            }
        }
        let t = clock();
        if pending.is_none() && refresh_due(last_refresh, t, interval_ms) {
            last_refresh = t;
            let (tx, r) = sync_channel(1);
            let f = Arc::clone(refresh);
            std::thread::spawn(move || {
                let _ = tx.send(f());
            });
            pending = Some(r);
        }
        if let Ok(ev) = rx.recv_timeout(Duration::from_millis(100)) {
            record(ev);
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

    use std::sync::mpsc::channel;

    #[test]
    fn shutdown_stops_collector_before_joining_worker() {
        let stop = Arc::new(AtomicBool::new(false));
        let log = Arc::new(Mutex::new(Vec::new()));
        let (release_tx, release_rx) = channel::<()>();
        let (s, l) = (Arc::clone(&stop), Arc::clone(&log));
        let worker = std::thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                std::thread::yield_now();
            }
            // Only the collector stop releases us; joining first would never get here in time.
            let got = release_rx.recv_timeout(Duration::from_secs(10)).is_ok();
            l.lock().unwrap().push(if got { "exit" } else { "timeout" });
        });
        let l2 = Arc::clone(&log);
        let s2 = Arc::clone(&stop);
        shutdown(&stop, Some(worker), move || {
            assert!(s2.load(Ordering::Relaxed), "flag set before stop");
            l2.lock().unwrap().push("stop");
            release_tx.send(()).unwrap();
        });
        assert_eq!(*log.lock().unwrap(), vec!["stop", "exit"]);
    }

    #[test]
    fn hung_refresh_does_not_block_drain_or_shutdown() {
        let stop = Arc::new(AtomicBool::new(false));
        let (ev_tx, ev_rx) = channel::<u32>();
        let (started_tx, started_rx) = channel::<()>();
        let (block_tx, block_rx) = channel::<()>();
        let block_rx = Mutex::new(block_rx);
        let started_tx = Mutex::new(started_tx);
        // Never returns until the test releases it at the very end.
        let refresh: Arc<dyn Fn() -> u32 + Send + Sync> = Arc::new(move || {
            let _ = started_tx.lock().unwrap().send(());
            let _ = block_rx.lock().unwrap().recv();
            1
        });
        let (rec_tx, rec_rx) = channel::<u32>();
        let (done_tx, done_rx) = channel::<()>();
        let s = Arc::clone(&stop);
        let worker = std::thread::spawn(move || {
            drain_loop(
                &ev_rx,
                &s,
                &refresh,
                0,
                || 1_000,
                |_v: u32| {},
                |e| rec_tx.send(e).unwrap(),
            );
            done_tx.send(()).unwrap();
        });
        started_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        // The drain keeps working while the refresh is stuck.
        ev_tx.send(7).unwrap();
        assert_eq!(rec_rx.recv_timeout(Duration::from_secs(10)).unwrap(), 7);
        stop.store(true, Ordering::Relaxed);
        done_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("worker exits although the refresh never returned");
        worker.join().unwrap();
        let _ = block_tx.send(());
    }
}
