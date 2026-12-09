//! CSV and JSON export of what the aggregator holds. Nothing is written here:
//! the caller decides where the text goes (stdout by default, a file only if asked).
//!
//! File paths reveal what the user does, so they are dropped unless `include_paths` is set
//! (D68, the same rule as the alert log's `--log-paths`, D34): with the paths dropped the file
//! rows are left out entirely (a row without its name would only be noise). Process names stay.
//! The pure functions here serve the `export` command and the GUI's "Export history..." action.

use diskwatch_core::{known_pid, Aggregator, Counters, Filter, SortBy};
use serde_json::{json, Value};

pub struct ExportOptions {
    pub now_ms: u64,
    pub secs: u64,
    pub top: usize,
    pub by: SortBy,
    pub filter: Filter,
    /// Only this disk number (`None`: every disk).
    pub disk: Option<u32>,
    /// Only this volume (canonical `C:`, see `diskwatch_core::parse_volume_arg`): the disk
    /// entries then hold that volume's totals, rankings and history, and only the disk the
    /// volume lives on is listed. `None`: whole disks.
    pub volume: Option<String>,
    /// Write the file rows (full paths). Off by default: no file name leaves the aggregator.
    pub include_paths: bool,
    /// Totals only: no per-second history rows (the end-of-run summary of `--summary`).
    pub summary: bool,
    /// Events lost since the collector started (see `Live::export`), added to what the
    /// aggregator itself was told about. JSON only.
    pub lost_events: u64,
}

/// The two text formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Csv,
    Json,
}

impl ExportFormat {
    /// File extension without the dot.
    pub fn extension(self) -> &'static str {
        match self {
            ExportFormat::Csv => "csv",
            ExportFormat::Json => "json",
        }
    }
}

/// Render `agg` in `format`.
pub fn render(agg: &Aggregator, o: &ExportOptions, format: ExportFormat) -> String {
    match format {
        ExportFormat::Csv => to_csv(agg, o),
        ExportFormat::Json => to_json(agg, o),
    }
}

fn selected_disks(agg: &Aggregator, o: &ExportOptions) -> Vec<u32> {
    agg.disks()
        .into_iter()
        .filter(|d| o.disk.is_none_or(|x| x == *d))
        .filter(|d| {
            o.volume
                .as_deref()
                .is_none_or(|v| agg.volume_disk(v) == Some(*d))
        })
        .collect()
}

fn counters_json(c: &Counters) -> Value {
    json!({
        "read_bytes": c.read_bytes, "write_bytes": c.write_bytes,
        "read_ops": c.read_ops, "write_ops": c.write_ops,
        "latency_ops": c.latency_ops, "avg_latency_ms": c.avg_latency_ms(),
    })
}

pub fn to_json(agg: &Aggregator, o: &ExportOptions) -> String {
    let disks: Vec<Value> = selected_disks(agg, o)
        .into_iter()
        .map(|d| {
            let vol = o.volume.as_deref();
            let totals = match vol {
                Some(v) => agg.volume_totals(v, o.now_ms, o.secs),
                None => agg.disk_totals(d, o.now_ms, o.secs),
            };
            let procs: Vec<Value> = match vol {
                Some(v) => agg.top_processes_volume(v, o.now_ms, o.secs, o.by, o.top, &o.filter),
                None => agg.top_processes(d, o.now_ms, o.secs, o.by, o.top, &o.filter),
            }
            .iter()
                .map(|r| json!({"pid": known_pid(r.pid), "process": &*r.process, "counters": counters_json(&r.counters)}))
                .collect();
            let files: Vec<Value> = if !o.include_paths {
                Vec::new()
            } else {
                match vol {
                    Some(v) => agg.top_files_volume(v, o.now_ms, o.secs, o.by, o.top, &o.filter),
                    None => agg.top_files(d, o.now_ms, o.secs, o.by, o.top, &o.filter),
                }
                .iter()
                .map(|r| json!({"path": &*r.path, "pid": known_pid(r.pid), "process": &*r.process, "counters": counters_json(&r.counters)}))
                .collect()
            };
            let history: Vec<Value> = if o.summary {
                Vec::new()
            } else {
                match vol {
                    Some(v) => agg.volume_history(v, o.now_ms, o.secs),
                    None => agg.history(d, o.now_ms, o.secs),
                }
                .iter()
                .map(|(s, c)| json!({"second": s, "counters": counters_json(c)}))
                .collect()
            };
            // Per-volume totals of this disk (empty when a single volume was asked for).
            let volumes: Vec<Value> = if vol.is_some() {
                Vec::new()
            } else {
                agg.volumes_of_disk(d)
                    .iter()
                    .map(|v| {
                        let t = agg.volume_totals(v, o.now_ms, o.secs);
                        json!({"volume": &**v, "totals": counters_json(&t.counters)})
                    })
                    .collect()
            };
            json!({
                "disk": d,
                "volume": vol.map(diskwatch_core::canonical_volume),
                "totals": counters_json(&totals.counters),
                "processes": procs, "files": files, "history": history,
                "volumes": volumes,
            })
        })
        .collect();
    let doc = json!({
        "window_secs": o.secs,
        "paths_included": o.include_paths,
        "summary": o.summary,
        "disks": disks,
        "lost_events": agg.lost().saturating_add(o.lost_events),
        "late_dropped": agg.late_dropped(),
    });
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into())
}

/// Quote a CSV field; also neutralise spreadsheet formulas (`=`, `+`, `-`, `@`) in text.
pub fn csv_field(s: &str) -> String {
    let guarded = if s.starts_with(['=', '+', '-', '@']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if guarded.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

#[allow(clippy::too_many_arguments)]
fn csv_row(
    out: &mut String,
    disk: u32,
    volume: &str,
    kind: &str,
    name: &str,
    pid: u32,
    proc_: &str,
    c: &Counters,
) {
    // `volume` is the last column so readers that index the older columns keep working.
    out.push_str(&format!(
        "{disk},{kind},{},{},{},{},{},{},{},{},{}\n",
        csv_field(name),
        // an unknown process leaves the field empty
        known_pid(pid).map(|p| p.to_string()).unwrap_or_default(),
        csv_field(proc_),
        c.read_bytes,
        c.write_bytes,
        c.read_ops,
        c.write_ops,
        c.avg_latency_ms()
            .map(|ms| format!("{ms:.3}"))
            .unwrap_or_default(),
        csv_field(volume)
    ));
}

pub fn to_csv(agg: &Aggregator, o: &ExportOptions) -> String {
    let mut out = String::from(
        "disk,kind,name,pid,process,read_bytes,write_bytes,read_ops,write_ops,avg_latency_ms,volume\n",
    );
    for d in selected_disks(agg, o) {
        match o.volume.as_deref().map(diskwatch_core::canonical_volume) {
            Some(v) => {
                let t = agg.volume_totals(&v, o.now_ms, o.secs);
                csv_row(&mut out, d, &v, "disk", "total", 0, "", &t.counters);
                for r in agg.top_processes_volume(&v, o.now_ms, o.secs, o.by, o.top, &o.filter) {
                    let (n, c) = (&r.process, &r.counters);
                    csv_row(&mut out, d, &v, "process", n, r.pid, n, c);
                }
                if o.include_paths {
                    for r in agg.top_files_volume(&v, o.now_ms, o.secs, o.by, o.top, &o.filter) {
                        let c = &r.counters;
                        csv_row(&mut out, d, &v, "file", &r.path, r.pid, &r.process, c);
                    }
                }
                if !o.summary {
                    for (s, c) in agg.volume_history(&v, o.now_ms, o.secs) {
                        csv_row(&mut out, d, &v, "history", &s.to_string(), 0, "", &c);
                    }
                }
            }
            None => {
                let t = agg.disk_totals(d, o.now_ms, o.secs);
                csv_row(&mut out, d, "", "disk", "total", 0, "", &t.counters);
                for v in agg.volumes_of_disk(d) {
                    let t = agg.volume_totals(&v, o.now_ms, o.secs);
                    csv_row(&mut out, d, &v, "volume", &v, 0, "", &t.counters);
                }
                for r in agg.top_processes(d, o.now_ms, o.secs, o.by, o.top, &o.filter) {
                    let (n, c) = (&r.process, &r.counters);
                    csv_row(&mut out, d, "", "process", n, r.pid, n, c);
                }
                if o.include_paths {
                    for r in agg.top_files(d, o.now_ms, o.secs, o.by, o.top, &o.filter) {
                        let c = &r.counters;
                        csv_row(&mut out, d, "", "file", &r.path, r.pid, &r.process, c);
                    }
                }
                if !o.summary {
                    for (s, c) in agg.history(d, o.now_ms, o.secs) {
                        csv_row(&mut out, d, "", "history", &s.to_string(), 0, "", &c);
                    }
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use diskwatch_core::{Config, IoEvent, IoKind};
    use std::sync::Arc;

    fn agg() -> Aggregator {
        let mut a = Aggregator::new(Config::default());
        a.record(&IoEvent {
            volume: None,
            latency_us: None,
            ts_ms: 2000,
            disk: 1,
            pid: 7,
            process: Arc::from("=evil,\"x\".exe"),
            file: Some(Arc::from("C:\\dir\\a,b.txt")),
            kind: IoKind::Write,
            bytes: 100,
        });
        a
    }

    fn opts() -> ExportOptions {
        ExportOptions {
            now_ms: 2000,
            secs: 3,
            top: 5,
            by: SortBy::Bytes,
            filter: Filter::default(),
            disk: None,
            volume: None,
            include_paths: true,
            summary: false,
            lost_events: 0,
        }
    }

    fn two_disks() -> Aggregator {
        let mut a = agg();
        a.record(&IoEvent {
            volume: None,
            latency_us: None,
            ts_ms: 2000,
            disk: 2,
            pid: 8,
            process: Arc::from("other.exe"),
            file: Some(Arc::from("D:\\o.bin")),
            kind: IoKind::Read,
            bytes: 50,
        });
        a
    }

    #[test]
    fn disk_filter_limits_csv_and_json() {
        let a = two_disks();
        let all = to_csv(&a, &opts());
        assert!(all.contains("\n1,disk,") && all.contains("\n2,disk,"));
        let mut o = opts();
        o.disk = Some(2);
        let csv = to_csv(&a, &o);
        assert!(csv.contains("\n2,disk,") && !csv.contains("\n1,"), "{csv}");
        let v: Value = serde_json::from_str(&to_json(&a, &o)).unwrap();
        assert_eq!(v["disks"].as_array().unwrap().len(), 1);
        assert_eq!(v["disks"][0]["disk"], 2);
        o.disk = Some(9);
        let v: Value = serde_json::from_str(&to_json(&a, &o)).unwrap();
        assert!(v["disks"].as_array().unwrap().is_empty());
        let v: Value = serde_json::from_str(&to_json(&a, &opts())).unwrap();
        assert_eq!(v["disks"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn csv_escapes_quotes_commas_and_formulas() {
        assert_eq!(csv_field("plain"), "plain");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field("=1+1"), "'=1+1");
        assert_eq!(csv_field("@x"), "'@x");
        assert_eq!(csv_field("-1"), "'-1");
        assert_eq!(csv_field("+1"), "'+1");
        // only a leading character is dangerous
        assert_eq!(csv_field("a-b+c=d@e"), "a-b+c=d@e");
        assert_eq!(csv_field(""), "");
        // guard and quoting combine: the quote goes inside the CSV quotes
        assert_eq!(csv_field("-a,b"), "\"'-a,b\"");
    }

    #[test]
    fn csv_has_header_and_one_block_per_disk() {
        let csv = to_csv(&agg(), &opts());
        let lines: Vec<&str> = csv.lines().collect();
        assert!(lines[0].starts_with("disk,kind,name,pid,process,"));
        assert!(lines.contains(&"1,disk,total,0,,0,100,0,1,,"));
        assert!(csv.contains("1,file,\"C:\\dir\\a,b.txt\",7,"));
        assert!(csv.contains("'=evil"), "formula guard missing: {csv}");
        assert_eq!(lines.iter().filter(|l| l.contains(",history,")).count(), 3);
    }

    #[test]
    fn json_is_valid_and_complete() {
        let v: Value = serde_json::from_str(&to_json(&agg(), &opts())).unwrap();
        assert_eq!(v["window_secs"], 3);
        assert_eq!(v["disks"][0]["disk"], 1);
        assert_eq!(v["disks"][0]["totals"]["write_bytes"], 100);
        assert_eq!(v["disks"][0]["files"][0]["path"], "C:\\dir\\a,b.txt");
        assert_eq!(v["disks"][0]["history"].as_array().unwrap().len(), 3);
        assert_eq!(v["lost_events"], 0);
    }

    #[test]
    fn lost_events_and_late_dropped_are_exported_under_their_own_names() {
        let mut a = agg(); // newest second on disk 1 is 2
        a.note_lost(5);
        let late = |ts_ms| IoEvent {
            volume: None,
            latency_us: None,
            ts_ms,
            disk: 1,
            pid: 7,
            process: Arc::from("p.exe"),
            file: None,
            kind: IoKind::Read,
            bytes: 1,
        };
        a.record(&late(500)); // no bucket for second 0: counted as late
        a.record(&late(400));
        assert_eq!((a.lost(), a.late_dropped()), (5, 2));
        let v: Value = serde_json::from_str(&to_json(&a, &opts())).unwrap();
        assert_eq!(v["lost_events"], 5);
        // what the collector counted comes on top, and never wraps
        for (collector, all) in [(7, 12), (u64::MAX, u64::MAX)] {
            let o = ExportOptions {
                lost_events: collector,
                ..opts()
            };
            let v: Value = serde_json::from_str(&to_json(&a, &o)).unwrap();
            assert_eq!(v["lost_events"], all);
        }
        assert_eq!(v["late_dropped"], 2);
    }

    #[test]
    fn filter_applies_to_export() {
        let kind = |csv: &str, k: &str| csv.lines().any(|l| l.starts_with(&format!("1,{k},")));
        let mut o = opts();
        o.include_paths = true;
        let csv = to_csv(&agg(), &o);
        assert!(kind(&csv, "file") && kind(&csv, "process"), "{csv}");
        // legacy path flag
        o.filter = Filter::legacy(None, Some("nomatch")).unwrap();
        let csv = to_csv(&agg(), &o);
        assert!(!kind(&csv, "file"));
        assert!(
            kind(&csv, "process"),
            "a path term does not touch process rows"
        );
        // unified language: pid, exact name, path
        for (text, files, procs) in [
            ("pid=7", true, true),
            ("pid=8", false, false),
            ("pname~EVIL", true, true),
            ("pname=evil", false, false),
            ("path~a,b", true, true),
            ("path~zzz", false, true),
        ] {
            o.filter = Filter::parse(text).unwrap();
            let csv = to_csv(&agg(), &o);
            assert_eq!(kind(&csv, "file"), files, "{text}");
            assert_eq!(kind(&csv, "process"), procs, "{text}");
        }
    }

    #[test]
    fn latency_is_exported_when_measured() {
        let mut a = Aggregator::new(Config::default());
        for us in [1_000u64, 3_000] {
            a.record(&IoEvent {
                volume: None,
                latency_us: Some(us),
                ts_ms: 2000,
                disk: 1,
                pid: 7,
                process: Arc::from("p.exe"),
                file: Some(Arc::from("C:\\f")),
                kind: IoKind::Read,
                bytes: 10,
            });
        }
        let csv = to_csv(&a, &opts());
        assert!(csv.contains("1,disk,total,0,,20,0,2,0,2.000,"), "{csv}");
        let v: Value = serde_json::from_str(&to_json(&a, &opts())).unwrap();
        assert_eq!(v["disks"][0]["totals"]["avg_latency_ms"], 2.0);
        assert_eq!(v["disks"][0]["totals"]["latency_ops"], 2);
        // an unmeasured disk exports null, not 0
        let none: Value = serde_json::from_str(&to_json(&agg(), &opts())).unwrap();
        assert!(none["disks"][0]["totals"]["avg_latency_ms"].is_null());
    }

    fn vol_ev(ms: u64, disk: u32, vol: Option<&str>, pid: u32, file: &str, bytes: u64) -> IoEvent {
        IoEvent {
            volume: vol.map(Arc::from),
            latency_us: None,
            ts_ms: ms,
            disk,
            pid,
            process: Arc::from(format!("p{pid}.exe")),
            file: Some(Arc::from(file)),
            kind: IoKind::Read,
            bytes,
        }
    }

    fn with_volumes() -> Aggregator {
        let mut a = Aggregator::new(Config::default());
        a.record(&vol_ev(2000, 0, Some("C:"), 1, "C:\\a.txt", 100));
        a.record(&vol_ev(2000, 0, Some("D:"), 2, "D:\\b.txt", 700));
        a.record(&vol_ev(2000, 0, None, 3, "\\\\srv\\s\\c.txt", 5));
        a.record(&vol_ev(2000, 1, Some("E:"), 4, "E:\\e.txt", 9));
        a
    }

    #[test]
    fn csv_gains_a_trailing_volume_column_and_volume_rows() {
        let csv = to_csv(&with_volumes(), &opts());
        let lines: Vec<&str> = csv.lines().collect();
        assert!(lines[0].ends_with(",avg_latency_ms,volume"), "{csv}");
        // every row has the same number of fields as the header
        let width = lines[0].split(',').count();
        for l in lines.iter().filter(|l| !l.contains('"')) {
            assert_eq!(l.split(',').count(), width, "{l}");
        }
        // the disk row is the whole disk, with no volume, and still counts the UNC read
        assert!(lines.contains(&"0,disk,total,0,,805,0,3,0,,"), "{csv}");
        assert!(lines.contains(&"0,volume,C:,0,,100,0,1,0,,C:"), "{csv}");
        assert!(lines.contains(&"0,volume,D:,0,,700,0,1,0,,D:"), "{csv}");
        assert!(lines.contains(&"1,volume,E:,0,,9,0,1,0,,E:"), "{csv}");
        // old columns keep their positions
        assert!(csv.contains("\n0,file,"), "{csv}");
    }

    #[test]
    fn volume_filter_scopes_csv_to_that_volume() {
        let mut o = opts();
        o.volume = Some("d:".into());
        let csv = to_csv(&with_volumes(), &o);
        let lines: Vec<&str> = csv.lines().collect();
        assert!(lines.contains(&"0,disk,total,0,,700,0,1,0,,D:"), "{csv}");
        assert!(
            csv.contains(",file,D:\\b.txt,2,p2.exe,700,0,1,0,,D:"),
            "{csv}"
        );
        assert!(!csv.contains("a.txt") && !csv.contains("c.txt"), "{csv}");
        assert!(!csv.contains("\n1,"), "other disk must not appear: {csv}");
        assert!(!csv.contains(",volume,"), "{csv}");
        // every row carries the volume
        for l in &lines[1..] {
            assert!(l.ends_with(",D:"), "{l}");
        }
    }

    #[test]
    fn volume_filter_combines_with_the_disk_filter() {
        let a = with_volumes();
        let mut o = opts();
        o.volume = Some("E:".into());
        o.disk = Some(0);
        // E: lives on disk 1, so disk 0 + E: matches nothing
        assert_eq!(to_csv(&a, &o).lines().count(), 1);
        let v: Value = serde_json::from_str(&to_json(&a, &o)).unwrap();
        assert!(v["disks"].as_array().unwrap().is_empty());
        o.disk = Some(1);
        let v: Value = serde_json::from_str(&to_json(&a, &o)).unwrap();
        assert_eq!(v["disks"].as_array().unwrap().len(), 1);
        o.volume = Some("Z:".into()); // never seen
        assert!(to_csv(&a, &o).lines().count() == 1);
    }

    #[test]
    fn json_has_volume_field_and_per_volume_totals() {
        let v: Value = serde_json::from_str(&to_json(&with_volumes(), &opts())).unwrap();
        let d0 = &v["disks"][0];
        assert!(d0["volume"].is_null());
        assert_eq!(d0["totals"]["read_bytes"], 805);
        let vols = d0["volumes"].as_array().unwrap();
        assert_eq!(vols.len(), 2);
        assert_eq!(vols[0]["volume"], "C:");
        assert_eq!(vols[0]["totals"]["read_bytes"], 100);
        assert_eq!(vols[1]["volume"], "D:");
        assert_eq!(vols[1]["totals"]["read_bytes"], 700);
        // a disk without lettered traffic still has the field, empty
        let mut plain = Aggregator::new(Config::default());
        plain.record(&vol_ev(2000, 0, None, 1, "x", 1));
        let v: Value = serde_json::from_str(&to_json(&plain, &opts())).unwrap();
        assert_eq!(v["disks"][0]["volumes"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn json_with_a_volume_filter_scopes_everything_to_it() {
        let mut o = opts();
        o.volume = Some("c:".into());
        let v: Value = serde_json::from_str(&to_json(&with_volumes(), &o)).unwrap();
        let d = &v["disks"][0];
        assert_eq!(v["disks"].as_array().unwrap().len(), 1);
        assert_eq!(d["volume"], "C:");
        assert_eq!(d["totals"]["read_bytes"], 100);
        assert_eq!(d["files"].as_array().unwrap().len(), 1);
        assert_eq!(d["files"][0]["path"], "C:\\a.txt");
        assert_eq!(d["processes"].as_array().unwrap().len(), 1);
        assert_eq!(d["history"].as_array().unwrap().len(), 3);
        assert!(d["volumes"].as_array().unwrap().is_empty());
    }

    #[test]
    fn csv_volume_field_is_escaped_like_any_other() {
        // a device-style volume key has a backslash but no comma; a hostile name still quotes
        let mut a = Aggregator::new(Config::default());
        a.record(&vol_ev(2000, 0, Some("=x,y"), 1, "f", 1));
        let csv = to_csv(&a, &opts());
        assert!(csv.contains(",\"'=x,y\""), "{csv}");
    }

    // --- D68: paths dropped by default, summary, render ---

    const HEADER: &str =
        "disk,kind,name,pid,process,read_bytes,write_bytes,read_ops,write_ops,avg_latency_ms,volume";

    fn private() -> ExportOptions {
        ExportOptions {
            include_paths: false,
            ..opts()
        }
    }

    #[test]
    fn empty_aggregator_exports_only_the_header_and_an_empty_disk_list() {
        let a = Aggregator::new(Config::default());
        for o in [opts(), private()] {
            assert_eq!(to_csv(&a, &o), format!("{HEADER}\n"));
            let v: Value = serde_json::from_str(&to_json(&a, &o)).unwrap();
            assert!(v["disks"].as_array().unwrap().is_empty());
            assert_eq!(v["lost_events"], 0);
            assert_eq!(v["window_secs"], 3);
        }
    }

    #[test]
    fn column_order_is_stable() {
        let csv = to_csv(&agg(), &opts());
        assert_eq!(csv.lines().next(), Some(HEADER));
        // the old columns keep their positions in every row kind
        let row = csv.lines().find(|l| l.contains(",file,")).unwrap();
        assert!(row.starts_with("1,file,\"C:\\dir\\a,b.txt\",7,"), "{row}");
        let v: Value = serde_json::from_str(&to_json(&agg(), &opts())).unwrap();
        let keys: Vec<&String> = v["disks"][0].as_object().unwrap().keys().collect();
        for k in [
            "disk",
            "files",
            "history",
            "processes",
            "totals",
            "volume",
            "volumes",
        ] {
            assert!(keys.iter().any(|x| *x == k), "{k} missing in {keys:?}");
        }
    }

    #[test]
    fn paths_are_dropped_from_csv_unless_asked() {
        let a = two_disks();
        let off = to_csv(&a, &private());
        assert!(!off.contains(",file,"), "{off}");
        for secret in ["a,b.txt", "dir", "o.bin", "D:\\"] {
            assert!(!off.contains(secret), "{secret} leaked: {off}");
        }
        // everything else is still there: disks, processes, history
        assert!(off.contains("\n1,disk,total,"), "{off}");
        assert!(off.contains(",process,"), "{off}");
        assert_eq!(off.lines().filter(|l| l.contains(",history,")).count(), 6);
        let on = to_csv(&a, &opts());
        assert!(on.contains("o.bin") && on.contains("a,b.txt"), "{on}");
        // the only difference is the file rows
        let strip = |t: &str| {
            t.lines()
                .filter(|l| !l.contains(",file,"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        assert_eq!(strip(&on), strip(&off));
    }

    #[test]
    fn paths_are_dropped_from_json_unless_asked() {
        let a = two_disks();
        let text = to_json(&a, &private());
        for secret in ["a,b.txt", "dir", "o.bin"] {
            assert!(!text.contains(secret), "{secret} leaked: {text}");
        }
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["paths_included"], false);
        for d in v["disks"].as_array().unwrap() {
            assert!(d["files"].as_array().unwrap().is_empty());
            assert!(!d["processes"].as_array().unwrap().is_empty());
        }
        let v: Value = serde_json::from_str(&to_json(&a, &opts())).unwrap();
        assert_eq!(v["paths_included"], true);
        assert_eq!(v["disks"][0]["files"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn paths_are_dropped_with_a_volume_filter_too() {
        let mut o = private();
        o.volume = Some("D:".into());
        let a = with_volumes();
        let csv = to_csv(&a, &o);
        assert!(!csv.contains("b.txt") && !csv.contains(",file,"), "{csv}");
        assert!(csv.contains("0,disk,total,0,,700,"), "{csv}");
        let text = to_json(&a, &o);
        assert!(!text.contains("b.txt"), "{text}");
        o.include_paths = true;
        assert!(to_csv(&a, &o).contains("D:\\b.txt"));
        assert!(to_json(&a, &o).contains("b.txt"));
    }

    #[test]
    fn one_disk_export_has_that_disk_only_with_totals() {
        let mut o = private();
        o.disk = Some(1);
        let csv = to_csv(&two_disks(), &o);
        assert!(
            csv.lines().any(|l| l == "1,disk,total,0,,0,100,0,1,,"),
            "{csv}"
        );
        assert!(!csv.contains("\n2,"), "{csv}");
        assert!(csv.contains(",process,"), "{csv}");
    }

    #[test]
    fn csv_cells_with_newlines_carriage_returns_and_formulas_are_neutralised() {
        let mut a = Aggregator::new(Config::default());
        let mut e = vol_ev(2000, 0, Some("C:"), 1, "C:\\x\ny\r,\"z\".txt", 5);
        e.process = Arc::from("@cmd\n|calc");
        a.record(&e);
        let mut f = vol_ev(2000, 0, Some("C:"), 2, "-2+3.txt", 5);
        f.process = Arc::from("+sum");
        a.record(&f);
        let csv = to_csv(&a, &opts());
        // the multi-line path is one quoted cell with doubled quotes
        assert!(csv.contains("\"C:\\x\ny\r,\"\"z\"\".txt\""), "{csv:?}");
        // formula starters get a leading apostrophe, in the file and process cells alike
        assert!(csv.contains("\"'@cmd\n|calc\""), "{csv:?}");
        assert!(csv.contains(",'-2+3.txt,2,'+sum,"), "{csv:?}");
        assert!(
            !csv.contains(",=") && !csv.contains(",@") && !csv.contains(",+"),
            "{csv:?}"
        );
        assert_eq!(csv_field("a\rb"), "\"a\rb\"");
        assert_eq!(csv_field("=\n"), "\"'=\n\"");
    }

    #[test]
    fn summary_drops_the_per_second_history_and_keeps_every_total() {
        let a = with_volumes();
        let full = to_csv(&a, &opts());
        let mut o = opts();
        o.summary = true;
        let sum = to_csv(&a, &o);
        assert!(!sum.contains(",history,"), "{sum}");
        assert!(full.contains(",history,"));
        let keep = |t: &str| {
            t.lines()
                .filter(|l| !l.contains(",history,"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        assert_eq!(keep(&full), sum.trim_end());
        // with a volume filter as well
        o.volume = Some("C:".into());
        let sum = to_csv(&a, &o);
        assert!(
            !sum.contains(",history,") && sum.contains(",file,"),
            "{sum}"
        );
        let v: Value = serde_json::from_str(&to_json(&a, &o)).unwrap();
        assert_eq!(v["summary"], true);
        assert!(v["disks"][0]["history"].as_array().unwrap().is_empty());
        assert_eq!(v["disks"][0]["totals"]["read_bytes"], 100);
        o.summary = false;
        let v: Value = serde_json::from_str(&to_json(&a, &o)).unwrap();
        assert_eq!(v["summary"], false);
        assert_eq!(v["disks"][0]["history"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn render_dispatches_on_the_format_and_extensions_match() {
        let a = agg();
        assert_eq!(render(&a, &opts(), ExportFormat::Csv), to_csv(&a, &opts()));
        assert_eq!(
            render(&a, &opts(), ExportFormat::Json),
            to_json(&a, &opts())
        );
        assert_eq!(ExportFormat::Csv.extension(), "csv");
        assert_eq!(ExportFormat::Json.extension(), "json");
    }

    #[test]
    fn an_unknown_process_is_exported_without_a_pid() {
        let mut a = Aggregator::new(Config::default());
        a.record(&IoEvent {
            volume: None,
            latency_us: None,
            ts_ms: 2000,
            disk: 1,
            pid: diskwatch_core::NO_PID,
            process: Arc::from("<unknown>"),
            file: Some(Arc::from("C:\\u.bin")),
            kind: IoKind::Write,
            bytes: 100,
        });
        let json: Value = serde_json::from_str(&to_json(&a, &opts())).unwrap();
        assert_eq!(json["disks"][0]["processes"][0]["pid"], Value::Null);
        assert_eq!(json["disks"][0]["files"][0]["pid"], Value::Null);
        let csv = to_csv(&a, &opts());
        assert!(csv.contains("1,process,<unknown>,,<unknown>,"), "{csv}");
        assert!(csv.contains("1,file,C:\\u.bin,,<unknown>,"), "{csv}");
        assert!(!csv.contains("4294967295"));
    }
}
