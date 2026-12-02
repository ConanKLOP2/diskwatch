//! CSV and JSON export of what the aggregator holds. Nothing is written here:
//! the caller decides where the text goes (stdout by default, a file only if asked).

use diskwatch_core::{Aggregator, Counters, Filter, SortBy};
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
                .map(|r| json!({"pid": r.pid, "process": &*r.process, "counters": counters_json(&r.counters)}))
                .collect();
            let files: Vec<Value> = match vol {
                Some(v) => agg.top_files_volume(v, o.now_ms, o.secs, o.by, o.top, &o.filter),
                None => agg.top_files(d, o.now_ms, o.secs, o.by, o.top, &o.filter),
            }
            .iter()
                .map(|r| json!({"path": &*r.path, "pid": r.pid, "process": &*r.process, "counters": counters_json(&r.counters)}))
                .collect();
            let history: Vec<Value> = match vol {
                Some(v) => agg.volume_history(v, o.now_ms, o.secs),
                None => agg.history(d, o.now_ms, o.secs),
            }
            .iter()
            .map(|(s, c)| json!({"second": s, "counters": counters_json(c)}))
            .collect();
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
        "disks": disks,
        "lost_events": agg.lost(),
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
        "{disk},{kind},{},{pid},{},{},{},{},{},{},{}\n",
        csv_field(name),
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
                for r in agg.top_files_volume(&v, o.now_ms, o.secs, o.by, o.top, &o.filter) {
                    let c = &r.counters;
                    csv_row(&mut out, d, &v, "file", &r.path, r.pid, &r.process, c);
                }
                for (s, c) in agg.volume_history(&v, o.now_ms, o.secs) {
                    csv_row(&mut out, d, &v, "history", &s.to_string(), 0, "", &c);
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
                for r in agg.top_files(d, o.now_ms, o.secs, o.by, o.top, &o.filter) {
                    let c = &r.counters;
                    csv_row(&mut out, d, "", "file", &r.path, r.pid, &r.process, c);
                }
                for (s, c) in agg.history(d, o.now_ms, o.secs) {
                    csv_row(&mut out, d, "", "history", &s.to_string(), 0, "", &c);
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
        assert_eq!(v["late_dropped"], 2);
    }

    #[test]
    fn filter_applies_to_export() {
        let mut o = opts();
        o.filter.path = Some("nomatch".into());
        let csv = to_csv(&agg(), &o);
        assert!(!csv.contains(",file,"));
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
}
