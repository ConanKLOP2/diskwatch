//! Data source of `diskwatch mcp`: a PDH sampling thread (per-disk numbers, history, no admin)
//! plus, when elevated, the ETW collector (process and file tables).

use crate::live::Live;
use diskwatch_core::aggregate::{FileRow, ProcessRow};
use diskwatch_core::report::{DiskReport, Report};
use diskwatch_core::{Config, Filter, SortBy};
use diskwatch_etw::session::Error as EtwError;
use diskwatch_mcp::ReportSource;
use diskwatch_pdh::{DiskSample, Sampler};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Seconds of history kept per disk (also the longest `disk_history` request).
const HISTORY_SECS: usize = 300;
/// Rows of each table put into a report.
const REPORT_ROWS: usize = 50;
/// How long the first report waits for the first PDH sample.
const FIRST_SAMPLE_WAIT: Duration = Duration::from_secs(5);

#[derive(Default)]
struct State {
    latest: Vec<DiskSample>,
    history: BTreeMap<u32, VecDeque<(f64, f64)>>,
    space: BTreeMap<u32, Option<(u64, u64)>>,
}

/// Live report source. ETW is optional: without administrator rights only per-disk totals exist.
pub struct LiveSource {
    state: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    live: Result<Live, String>,
}

impl LiveSource {
    pub fn start() -> Self {
        let state = Arc::new(Mutex::new(State::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let live = Live::start(Config {
            history_secs: 3600,
            ..Config::default()
        })
        .map_err(|e| match e {
            EtwError::NotElevated => {
                "not elevated: per-disk totals only; run the agent or terminal as Administrator \
                 for process and file data"
                    .to_string()
            }
            other => other.to_string(),
        });
        let (s, st) = (Arc::clone(&state), Arc::clone(&stop));
        let thread = std::thread::spawn(move || pdh_loop(s, st));
        let (s2, st2) = (Arc::clone(&state), Arc::clone(&stop));
        // Detached: GetDiskFreeSpaceExW may block on a sleeping drive and nothing may wait on it.
        std::thread::spawn(move || space_loop(s2, st2));
        Self {
            state,
            stop,
            thread: Some(thread),
            live,
        }
    }

    fn wait_for_first_sample(&self) {
        let start = Instant::now();
        while start.elapsed() < FIRST_SAMPLE_WAIT {
            if self
                .state
                .lock()
                .map(|s| !s.latest.is_empty())
                .unwrap_or(true)
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Drop for LiveSource {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        // `Live` stops and deletes the ETW session when dropped.
    }
}

impl ReportSource for LiveSource {
    fn report(&self, window_secs: u64) -> Report {
        self.wait_for_first_sample();
        let window_secs = window_secs.max(1);
        let tables = |disk: u32| -> (Vec<ProcessRow>, Vec<FileRow>) {
            match &self.live {
                Ok(l) => l
                    .with(|agg, now| {
                        let f = Filter::default();
                        (
                            agg.top_processes(
                                disk,
                                now,
                                window_secs,
                                SortBy::Bytes,
                                REPORT_ROWS,
                                &f,
                            ),
                            agg.top_files(disk, now, window_secs, SortBy::Bytes, REPORT_ROWS, &f),
                        )
                    })
                    .unwrap_or_default(),
                Err(_) => (Vec::new(), Vec::new()),
            }
        };
        let mut disks = Vec::new();
        if let Ok(st) = self.state.lock() {
            for s in &st.latest {
                let (top_processes, top_files) = tables(s.disk);
                let space = st.space.get(&s.disk).copied().flatten();
                disks.push(DiskReport {
                    disk: s.disk,
                    label: s.volumes.join(" "),
                    read_bps: s.read_bytes_per_sec,
                    write_bps: s.write_bytes_per_sec,
                    queue: s.queue_length,
                    latency_ms: s.sec_per_transfer * 1000.0,
                    active_percent: s.active_percent,
                    free_bytes: space.map(|x| x.0),
                    total_bytes: space.map(|x| x.1),
                    history: st
                        .history
                        .get(&s.disk)
                        .map(|h| h.iter().copied().collect())
                        .unwrap_or_default(),
                    top_processes,
                    top_files,
                });
            }
        }
        let stats = self.live.as_ref().ok().and_then(Live::stats);
        Report {
            window_secs,
            disks,
            etw_available: self.live.is_ok(),
            lost_events: stats.as_ref().and_then(|s| s.etw_lost).unwrap_or(0),
            unnamed_events: stats.as_ref().map_or(0, |s| s.decode.unnamed),
            unmapped_events: stats.as_ref().map_or(0, |s| s.decode.unmapped),
        }
    }

    fn status(&self) -> String {
        match &self.live {
            Ok(_) => "ETW running: per-disk totals plus process and file data".to_string(),
            Err(e) => e.clone(),
        }
    }
}

fn pdh_loop(state: Arc<Mutex<State>>, stop: Arc<AtomicBool>) {
    let Ok(mut sampler) = Sampler::new() else {
        return;
    };
    while !stop.load(Ordering::Relaxed) {
        if let Ok(rows) = sampler.sample() {
            if !rows.is_empty() {
                if let Ok(mut st) = state.lock() {
                    for r in &rows {
                        let h = st.history.entry(r.disk).or_default();
                        h.push_back((r.read_bytes_per_sec, r.write_bytes_per_sec));
                        while h.len() > HISTORY_SECS {
                            h.pop_front();
                        }
                    }
                    st.latest = rows;
                }
            }
        }
        for _ in 0..10 {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

fn space_loop(state: Arc<Mutex<State>>, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::Relaxed) {
        let volumes: Vec<(u32, Vec<String>)> = match state.lock() {
            Ok(st) => st
                .latest
                .iter()
                .map(|s| (s.disk, s.volumes.clone()))
                .collect(),
            Err(_) => return,
        };
        if volumes.is_empty() {
            // No disk known yet: look again soon instead of waiting a full period.
            std::thread::sleep(Duration::from_millis(300));
            continue;
        }
        for (disk, vols) in volumes {
            let each: Vec<_> = vols
                .iter()
                .map(|v| diskwatch_pdh::volume_space(v))
                .collect();
            let sum = diskwatch_pdh::sum_space(&each);
            if let Ok(mut st) = state.lock() {
                st.space.insert(disk, sum);
            }
        }
        let mut waited = Duration::ZERO;
        while waited < Duration::from_secs(5) && !stop.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(200));
            waited += Duration::from_millis(200);
        }
    }
}
