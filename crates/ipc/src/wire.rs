//! JSON <-> `Report` / `Alert`: the wire format. Everything read here comes from a peer and is
//! treated as hostile: wrong types and missing fields are errors naming the field, arrays are
//! capped, integers must be integers (no negatives, no floats), nothing panics.

use diskwatch_core::aggregate::{FileRow, ProcessRow};
use diskwatch_core::cache::{CacheClass, CacheEvidence};
use diskwatch_core::model::Counters;
use diskwatch_core::reconcile::{DiskGap, Gap, PhysicalSource};
use diskwatch_core::report::{
    DiskReport, Finding, FindingParams, Report, Severity, SlowKind, SpikeKind, VolumeReport,
};
use diskwatch_core::update_info::UpdateInfo;
use diskwatch_core::watch::{Alert, AlertFile, AlertParams, SuggestionKind, MAX_ALERT_FILES};
use diskwatch_core::{VolumeKind, VolumeNote};
use serde_json::{Map, Value};
use std::sync::Arc;

/// Most disks in one report.
pub const MAX_DISKS: usize = 64;
/// Most process rows (and most file rows) per disk.
pub const MAX_ROWS: usize = 500;
/// Most volumes (drive letters) per disk.
pub const MAX_VOLUMES: usize = 26;
/// Most history samples per disk.
pub const MAX_HISTORY: usize = 3600;
/// Most alerts in one list.
pub const MAX_ALERTS: usize = 500;

fn num(v: f64) -> Value {
    // Non-finite values have no JSON form: they become null (read back as 0.0 / None).
    serde_json::Number::from_f64(v).map_or(Value::Null, Value::Number)
}

fn opt_num(v: Option<f64>) -> Value {
    v.map_or(Value::Null, num)
}

fn opt_u64(v: Option<u64>) -> Value {
    v.map_or(Value::Null, Value::from)
}

fn counters_into(m: &mut Map<String, Value>, c: &Counters) {
    m.insert("read_bytes".into(), Value::from(c.read_bytes));
    m.insert("write_bytes".into(), Value::from(c.write_bytes));
    m.insert("read_ops".into(), Value::from(c.read_ops));
    m.insert("write_ops".into(), Value::from(c.write_ops));
    m.insert("latency_us_sum".into(), Value::from(c.latency_us_sum));
    m.insert("latency_ops".into(), Value::from(c.latency_ops));
}

fn process_row_to_json(p: &ProcessRow) -> Value {
    let mut m = Map::new();
    m.insert("pid".into(), Value::from(p.pid));
    m.insert("process".into(), Value::from(&*p.process));
    counters_into(&mut m, &p.counters);
    Value::Object(m)
}

fn file_row_to_json(f: &FileRow) -> Value {
    let mut m = Map::new();
    m.insert("path".into(), Value::from(&*f.path));
    m.insert("pid".into(), Value::from(f.pid));
    m.insert("process".into(), Value::from(&*f.process));
    counters_into(&mut m, &f.counters);
    Value::Object(m)
}

fn volume_to_json(v: &VolumeReport) -> Value {
    let mut m = Map::new();
    m.insert("volume".into(), Value::from(v.volume.as_str()));
    m.insert("read_bps".into(), num(v.read_bps));
    m.insert("write_bps".into(), num(v.write_bps));
    m.insert("queue".into(), opt_num(v.queue));
    m.insert("latency_ms".into(), opt_num(v.latency_ms));
    m.insert("free_bytes".into(), opt_u64(v.free_bytes));
    m.insert("total_bytes".into(), opt_u64(v.total_bytes));
    m.insert("note".into(), note_to_json(&v.note));
    m.insert(
        "top_processes".into(),
        Value::Array(v.top_processes.iter().map(process_row_to_json).collect()),
    );
    m.insert(
        "top_files".into(),
        Value::Array(v.top_files.iter().map(file_row_to_json).collect()),
    );
    Value::Object(m)
}

/// The raw numbers of a reconciliation (D67). The derived gap and percentage are not sent: the
/// reader recomputes them, so a peer cannot make them disagree with the bytes.
fn gap_to_json(g: &DiskGap) -> Value {
    let dir = |x: &Gap| serde_json::json!({"file_bytes": x.file_bytes, "physical_bytes": x.physical_bytes});
    serde_json::json!({
        "window_secs": g.window_secs,
        "source": g.source.as_str(),
        "read": dir(&g.read),
        "write": dir(&g.write),
        "no_file_bytes": g.no_file_bytes,
    })
}

fn disk_to_json(d: &DiskReport) -> Value {
    let mut m = Map::new();
    m.insert("disk".into(), Value::from(d.disk));
    m.insert("label".into(), Value::from(d.label.as_str()));
    m.insert("read_bps".into(), num(d.read_bps));
    m.insert("write_bps".into(), num(d.write_bps));
    m.insert("queue".into(), num(d.queue));
    m.insert("latency_ms".into(), num(d.latency_ms));
    m.insert("active_percent".into(), opt_num(d.active_percent));
    m.insert("free_bytes".into(), opt_u64(d.free_bytes));
    m.insert("total_bytes".into(), opt_u64(d.total_bytes));
    m.insert(
        "history".into(),
        Value::Array(
            d.history
                .iter()
                .map(|&(r, w)| Value::Array(vec![num(r), num(w)]))
                .collect(),
        ),
    );
    m.insert(
        "top_processes".into(),
        Value::Array(d.top_processes.iter().map(process_row_to_json).collect()),
    );
    m.insert(
        "top_files".into(),
        Value::Array(d.top_files.iter().map(file_row_to_json).collect()),
    );
    m.insert(
        "volumes".into(),
        Value::Array(d.volumes.iter().map(volume_to_json).collect()),
    );
    // Additive (D67): absent when unknown, so older readers see the same JSON.
    if let Some(g) = &d.reconcile {
        m.insert("reconcile".into(), gap_to_json(g));
    }
    Value::Object(m)
}

/// `Report` -> JSON. Findings are not part of a report, so they are never sent.
pub fn report_to_json(r: &Report) -> Value {
    let mut m = Map::new();
    m.insert("window_secs".into(), Value::from(r.window_secs));
    m.insert(
        "disks".into(),
        Value::Array(r.disks.iter().map(disk_to_json).collect()),
    );
    m.insert("etw_available".into(), Value::from(r.etw_available));
    m.insert("lost_events".into(), Value::from(r.lost_events));
    m.insert("unnamed_events".into(), Value::from(r.unnamed_events));
    m.insert("unmapped_events".into(), Value::from(r.unmapped_events));
    Value::Object(m)
}

/// `SuggestionKind` -> JSON: a `kind` word plus the names it needs.
fn suggestion_to_json(k: &SuggestionKind) -> Value {
    match k {
        SuggestionKind::RestartService { name } => {
            serde_json::json!({"kind": "restart_service", "name": name})
        }
        SuggestionKind::ProgramFileOther { file_name, reader } => {
            serde_json::json!({"kind": "program_file_other", "file_name": file_name, "reader": reader})
        }
        SuggestionKind::KeepsReadingSameFile { image } => {
            serde_json::json!({"kind": "keeps_reading_same_file", "image": image})
        }
        SuggestionKind::CheckProcess { image } => {
            serde_json::json!({"kind": "check_process", "image": image})
        }
    }
}

/// `AlertParams` -> JSON (D56). Non-finite numbers become null like everywhere else here.
pub fn params_to_json(p: &AlertParams) -> Value {
    let mut m = Map::new();
    match p {
        AlertParams::SustainedIo {
            avg_bps,
            read_bps,
            write_bps,
            active_fraction,
            window_secs,
            hosted_services,
            suggestion,
        } => {
            m.insert("kind".into(), Value::from("sustained_io"));
            m.insert("avg_bps".into(), num(*avg_bps));
            m.insert("read_bps".into(), num(*read_bps));
            m.insert("write_bps".into(), num(*write_bps));
            m.insert("active_fraction".into(), num(*active_fraction));
            m.insert("window_secs".into(), num(*window_secs));
            m.insert(
                "hosted_services".into(),
                hosted_services.as_deref().map_or(Value::Null, Value::from),
            );
            m.insert(
                "suggestion".into(),
                suggestion.as_ref().map_or(Value::Null, suggestion_to_json),
            );
        }
        AlertParams::RepeatedRead {
            read_bytes,
            window_secs,
            file_size,
            ratio,
            modified_between_reads,
            process_count,
            suggestion,
        } => {
            m.insert("kind".into(), Value::from("repeated_read"));
            m.insert("read_bytes".into(), Value::from(*read_bytes));
            m.insert("window_secs".into(), num(*window_secs));
            m.insert("file_size".into(), opt_u64(*file_size));
            m.insert("ratio".into(), opt_num(*ratio));
            m.insert(
                "modified_between_reads".into(),
                Value::from(*modified_between_reads),
            );
            m.insert(
                "process_count".into(),
                process_count.map_or(Value::Null, Value::from),
            );
            m.insert(
                "suggestion".into(),
                suggestion.as_ref().map_or(Value::Null, suggestion_to_json),
            );
        }
    }
    Value::Object(m)
}

fn alert_file_to_json(f: &AlertFile) -> Value {
    serde_json::json!({
        "path": f.path,
        "read_bytes": f.read_bytes,
        "write_bytes": f.write_bytes,
    })
}

/// `Alert`s -> a JSON array.
/// An update status as it goes on the wire (D115): a state word, a few file names, a flag.
pub fn update_info_to_json(info: &UpdateInfo) -> Value {
    let info = info.clone().clamped();
    serde_json::json!({"state": info.state, "files": info.files, "asked": info.asked})
}

/// Read an update status the other side sent; anything unexpected is an error, and the values
/// are clamped again so that a misbehaving app cannot make the client pass on more.
pub fn update_info_from_json(v: &Value) -> Result<UpdateInfo, String> {
    let state = v
        .get("state")
        .and_then(Value::as_str)
        .ok_or("missing field state")?
        .to_string();
    let files = v
        .get("files")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|f| f.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let asked = v.get("asked").and_then(Value::as_bool).unwrap_or(false);
    Ok(UpdateInfo {
        state,
        files,
        asked,
    }
    .clamped())
}

pub fn alerts_to_json(a: &[Alert]) -> Value {
    Value::Array(
        a.iter()
            .map(|x| {
                let mut m = Map::new();
                m.insert("key".into(), Value::from(x.key.as_str()));
                m.insert("severity".into(), Value::from(x.severity.as_str()));
                m.insert("code".into(), Value::from(x.code));
                m.insert("disk".into(), Value::from(x.disk));
                m.insert("process".into(), Value::from(x.process.as_str()));
                m.insert("pid".into(), Value::from(x.pid));
                m.insert(
                    "label".into(),
                    x.label.as_deref().map_or(Value::Null, Value::from),
                );
                m.insert(
                    "file".into(),
                    x.file.as_deref().map_or(Value::Null, Value::from),
                );
                m.insert("title".into(), Value::from(x.title.as_str()));
                m.insert("detail".into(), Value::from(x.detail.as_str()));
                m.insert(
                    "suggestion".into(),
                    x.suggestion.as_deref().map_or(Value::Null, Value::from),
                );
                m.insert("first_seen_ms".into(), Value::from(x.first_seen_ms));
                m.insert("last_seen_ms".into(), Value::from(x.last_seen_ms));
                // Additive (D49): absent when unknown, so older readers see the same JSON.
                if let Some(c) = &x.cache_served {
                    m.insert(
                        "cache".into(),
                        serde_json::json!({
                            "state": c.class.as_str(),
                            "file_read_bytes": c.file_read_bytes,
                            "disk_read_bytes": c.disk_read_bytes,
                        }),
                    );
                }
                // Additive (D56): absent when unknown, so older readers see the same JSON.
                if let Some(p) = &x.params {
                    m.insert("params".into(), params_to_json(p));
                }
                // Additive: absent when there are none, so older readers see the same JSON.
                if !x.top_files.is_empty() {
                    m.insert(
                        "top_files".into(),
                        Value::Array(x.top_files.iter().map(alert_file_to_json).collect()),
                    );
                    m.insert("top_files_secs".into(), Value::from(x.top_files_secs));
                }
                Value::Object(m)
            })
            .collect(),
    )
}

// ---------------------------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------------------------

type Obj = Map<String, Value>;

fn obj<'a>(v: &'a Value, what: &str) -> Result<&'a Obj, String> {
    v.as_object()
        .ok_or_else(|| format!("{what} must be an object"))
}

fn field<'a>(o: &'a Obj, name: &str) -> Result<&'a Value, String> {
    o.get(name).ok_or_else(|| format!("missing field {name}"))
}

fn get_u64(o: &Obj, name: &str) -> Result<u64, String> {
    field(o, name)?
        .as_u64()
        .ok_or_else(|| format!("field {name} must be an unsigned integer"))
}

fn get_u32(o: &Obj, name: &str) -> Result<u32, String> {
    u32::try_from(get_u64(o, name)?).map_err(|_| format!("field {name} is out of range"))
}

fn get_opt_u64(o: &Obj, name: &str) -> Result<Option<u64>, String> {
    match field(o, name)? {
        Value::Null => Ok(None),
        v => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("field {name} must be an unsigned integer or null")),
    }
}

fn f64_value(v: &Value, name: &str) -> Result<f64, String> {
    match v {
        Value::Null => Ok(0.0),
        Value::Number(n) => match n.as_f64() {
            Some(f) if f.is_finite() => Ok(f),
            _ => Ok(0.0),
        },
        _ => Err(format!("field {name} must be a number")),
    }
}

fn get_f64(o: &Obj, name: &str) -> Result<f64, String> {
    f64_value(field(o, name)?, name)
}

fn get_opt_f64(o: &Obj, name: &str) -> Result<Option<f64>, String> {
    match field(o, name)? {
        Value::Null => Ok(None),
        v => f64_value(v, name).map(Some),
    }
}

fn get_str<'a>(o: &'a Obj, name: &str) -> Result<&'a str, String> {
    field(o, name)?
        .as_str()
        .ok_or_else(|| format!("field {name} must be a string"))
}

fn get_opt_str(o: &Obj, name: &str) -> Result<Option<String>, String> {
    match field(o, name)? {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.clone())),
        _ => Err(format!("field {name} must be a string or null")),
    }
}

fn get_bool(o: &Obj, name: &str) -> Result<bool, String> {
    field(o, name)?
        .as_bool()
        .ok_or_else(|| format!("field {name} must be a boolean"))
}

fn get_arr<'a>(o: &'a Obj, name: &str, cap: usize) -> Result<&'a [Value], String> {
    let a = field(o, name)?
        .as_array()
        .ok_or_else(|| format!("field {name} must be an array"))?;
    if a.len() > cap {
        return Err(format!("field {name} has more than {cap} entries"));
    }
    Ok(a)
}

fn counters_from(o: &Obj) -> Result<Counters, String> {
    Ok(Counters {
        read_bytes: get_u64(o, "read_bytes")?,
        write_bytes: get_u64(o, "write_bytes")?,
        read_ops: get_u64(o, "read_ops")?,
        write_ops: get_u64(o, "write_ops")?,
        latency_us_sum: get_u64(o, "latency_us_sum")?,
        latency_ops: get_u64(o, "latency_ops")?,
    })
}

fn process_row_from(v: &Value) -> Result<ProcessRow, String> {
    let o = obj(v, "process row")?;
    Ok(ProcessRow {
        pid: get_u32(o, "pid")?,
        process: Arc::from(get_str(o, "process")?),
        counters: counters_from(o)?,
    })
}

fn file_row_from(v: &Value) -> Result<FileRow, String> {
    let o = obj(v, "file row")?;
    Ok(FileRow {
        path: Arc::from(get_str(o, "path")?),
        pid: get_u32(o, "pid")?,
        process: Arc::from(get_str(o, "process")?),
        counters: counters_from(o)?,
    })
}

fn history_from(a: &[Value]) -> Result<Vec<(f64, f64)>, String> {
    a.iter()
        .map(|s| match s.as_array().map(Vec::as_slice) {
            Some([r, w]) => Ok((f64_value(r, "history")?, f64_value(w, "history")?)),
            _ => Err("field history entries must be [read, write] pairs".to_string()),
        })
        .collect()
}

/// A volume name from the wire: exactly a canonical drive letter (`C:`), never a path.
fn volume_name_from(o: &Obj) -> Result<String, String> {
    let name = get_str(o, "volume")?;
    match diskwatch_core::parse_volume_arg(name) {
        Some(canon) if canon == name => Ok(canon),
        _ => Err("field volume must be a drive letter such as C:".to_string()),
    }
}

fn note_to_json(n: &VolumeNote) -> Value {
    let mut m = Map::new();
    m.insert("kind".into(), Value::from(n.kind.as_str()));
    m.insert("spans".into(), Value::from(n.spans));
    Value::Object(m)
}

/// The optional `note` of a volume (D70); absent or null (an older peer) is the default. A kind
/// that is not one of the five words, or a span that does not fit in 32 bits, is refused.
fn note_from(o: &Obj) -> Result<VolumeNote, String> {
    let n = match o.get("note") {
        None | Some(Value::Null) => return Ok(VolumeNote::default()),
        Some(v) => obj(v, "note")?,
    };
    let kind = get_str(n, "kind")?;
    Ok(VolumeNote {
        kind: VolumeKind::parse(kind)
            .ok_or_else(|| format!("field kind is not a volume kind: {kind}"))?,
        spans: get_u32(n, "spans")?,
    })
}

fn volume_from(v: &Value) -> Result<VolumeReport, String> {
    let o = obj(v, "volume")?;
    Ok(VolumeReport {
        volume: volume_name_from(o)?,
        read_bps: get_f64(o, "read_bps")?,
        write_bps: get_f64(o, "write_bps")?,
        queue: get_opt_f64(o, "queue")?,
        latency_ms: get_opt_f64(o, "latency_ms")?,
        free_bytes: get_opt_u64(o, "free_bytes")?,
        total_bytes: get_opt_u64(o, "total_bytes")?,
        note: note_from(o)?,
        top_processes: get_arr(o, "top_processes", MAX_ROWS)?
            .iter()
            .map(process_row_from)
            .collect::<Result<_, _>>()?,
        top_files: get_arr(o, "top_files", MAX_ROWS)?
            .iter()
            .map(file_row_from)
            .collect::<Result<_, _>>()?,
    })
}

/// The volumes of one disk from the wire. A drive letter may appear once per disk: names are
/// already exactly canonical, so a repeat is the same letter, and a peer that sends one is
/// refused instead of having one letter drawn or counted twice.
fn volumes_from(o: &Obj) -> Result<Vec<VolumeReport>, String> {
    let volumes: Vec<VolumeReport> = match o.get("volumes") {
        // Optional: a peer that predates per-volume data simply has none.
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(_) => get_arr(o, "volumes", MAX_VOLUMES)?
            .iter()
            .map(volume_from)
            .collect::<Result<_, _>>()?,
    };
    for (i, v) in volumes.iter().enumerate() {
        if volumes[..i]
            .iter()
            .any(|w| w.volume.eq_ignore_ascii_case(&v.volume))
        {
            return Err(format!("field volumes lists {} twice", v.volume));
        }
    }
    Ok(volumes)
}

fn gap_dir_from(o: &Obj, name: &str) -> Result<Gap, String> {
    let d = obj(field(o, name)?, name)?;
    Ok(Gap::new(
        get_u64(d, "file_bytes")?,
        get_u64(d, "physical_bytes")?,
    ))
}

/// The optional reconciliation of a disk. Only the raw numbers are read; the gap is recomputed.
fn reconcile_from(o: &Obj) -> Result<Option<DiskGap>, String> {
    let g = match o.get("reconcile") {
        None | Some(Value::Null) => return Ok(None),
        Some(v) => obj(v, "reconcile")?,
    };
    let source = PhysicalSource::parse(get_str(g, "source")?)
        .ok_or_else(|| "field source must be diskio or pdh".to_string())?;
    let no_file_bytes = get_opt_u64(g, "no_file_bytes")?;
    if source == PhysicalSource::Pdh && no_file_bytes.is_some() {
        return Err("field no_file_bytes needs source diskio".to_string());
    }
    Ok(Some(DiskGap {
        window_secs: get_u64(g, "window_secs")?,
        source,
        read: gap_dir_from(g, "read")?,
        write: gap_dir_from(g, "write")?,
        no_file_bytes,
    }))
}

fn disk_from(v: &Value) -> Result<DiskReport, String> {
    let o = obj(v, "disk")?;
    Ok(DiskReport {
        volumes: volumes_from(o)?,
        reconcile: reconcile_from(o)?,
        disk: get_u32(o, "disk")?,
        label: get_str(o, "label")?.to_string(),
        read_bps: get_f64(o, "read_bps")?,
        write_bps: get_f64(o, "write_bps")?,
        queue: get_f64(o, "queue")?,
        latency_ms: get_f64(o, "latency_ms")?,
        active_percent: get_opt_f64(o, "active_percent")?,
        free_bytes: get_opt_u64(o, "free_bytes")?,
        total_bytes: get_opt_u64(o, "total_bytes")?,
        history: history_from(get_arr(o, "history", MAX_HISTORY)?)?,
        top_processes: get_arr(o, "top_processes", MAX_ROWS)?
            .iter()
            .map(process_row_from)
            .collect::<Result<_, _>>()?,
        top_files: get_arr(o, "top_files", MAX_ROWS)?
            .iter()
            .map(file_row_from)
            .collect::<Result<_, _>>()?,
    })
}

/// JSON -> `Report`. Unknown extra fields (such as `truncated`) are ignored.
pub fn report_from_json(v: &Value) -> Result<Report, String> {
    let o = obj(v, "report")?;
    Ok(Report {
        window_secs: get_u64(o, "window_secs")?,
        disks: get_arr(o, "disks", MAX_DISKS)?
            .iter()
            .map(disk_from)
            .collect::<Result<_, _>>()?,
        etw_available: get_bool(o, "etw_available")?,
        lost_events: get_u64(o, "lost_events")?,
        unnamed_events: get_u64(o, "unnamed_events")?,
        unmapped_events: get_u64(o, "unmapped_events")?,
    })
}

fn severity_from(s: &str) -> Result<Severity, String> {
    match s {
        "info" => Ok(Severity::Info),
        "warning" => Ok(Severity::Warning),
        "critical" => Ok(Severity::Critical),
        _ => Err("field severity has an unknown value".to_string()),
    }
}

/// Alert codes are `&'static str`: only the known ones can be read back.
fn code_from(s: &str) -> Result<&'static str, String> {
    match s {
        "sustained_io" => Ok("sustained_io"),
        "repeated_read" => Ok("repeated_read"),
        _ => Err("field code has an unknown value".to_string()),
    }
}

/// The optional `cache` object; absent or null (an older server) is `None`.
fn cache_from(o: &Obj) -> Result<Option<CacheEvidence>, String> {
    let c = match o.get("cache") {
        None | Some(Value::Null) => return Ok(None),
        Some(c) => obj(c, "cache")?,
    };
    let class = CacheClass::parse(get_str(c, "state")?)
        .ok_or_else(|| "field state has an unknown value".to_string())?;
    Ok(Some(CacheEvidence {
        class,
        file_read_bytes: get_u64(c, "file_read_bytes")?,
        disk_read_bytes: get_u64(c, "disk_read_bytes")?,
    }))
}

/// A rate or window: not negative (a non-finite number arrives as null = 0.0).
fn get_nonneg(o: &Obj, name: &str) -> Result<f64, String> {
    let v = get_f64(o, name)?;
    if v < 0.0 {
        return Err(format!("field {name} must not be negative"));
    }
    Ok(v)
}

fn suggestion_from(o: &Obj) -> Result<Option<SuggestionKind>, String> {
    let s = match field(o, "suggestion")? {
        Value::Null => return Ok(None),
        v => obj(v, "suggestion")?,
    };
    let text = |n: &str| get_str(s, n).map(str::to_string);
    Ok(Some(match get_str(s, "kind")? {
        "restart_service" => SuggestionKind::RestartService {
            name: text("name")?,
        },
        "program_file_other" => SuggestionKind::ProgramFileOther {
            file_name: text("file_name")?,
            reader: text("reader")?,
        },
        "keeps_reading_same_file" => SuggestionKind::KeepsReadingSameFile {
            image: text("image")?,
        },
        "check_process" => SuggestionKind::CheckProcess {
            image: text("image")?,
        },
        _ => return Err("field kind has an unknown value".to_string()),
    }))
}

/// The optional `params` object; absent or null (an older server) is `None`.
fn params_from(o: &Obj) -> Result<Option<AlertParams>, String> {
    let p = match o.get("params") {
        None | Some(Value::Null) => return Ok(None),
        Some(p) => obj(p, "params")?,
    };
    match get_str(p, "kind")? {
        "sustained_io" => {
            let active_fraction = get_nonneg(p, "active_fraction")?;
            if active_fraction > 1.0 {
                return Err("field active_fraction must be at most 1".to_string());
            }
            Ok(Some(AlertParams::SustainedIo {
                avg_bps: get_nonneg(p, "avg_bps")?,
                read_bps: get_nonneg(p, "read_bps")?,
                write_bps: get_nonneg(p, "write_bps")?,
                active_fraction,
                window_secs: get_nonneg(p, "window_secs")?,
                hosted_services: get_opt_str(p, "hosted_services")?,
                suggestion: suggestion_from(p)?,
            }))
        }
        "repeated_read" => {
            let ratio = match get_opt_f64(p, "ratio")? {
                Some(r) if r < 0.0 => return Err("field ratio must not be negative".to_string()),
                r => r,
            };
            Ok(Some(AlertParams::RepeatedRead {
                read_bytes: get_u64(p, "read_bytes")?,
                window_secs: get_nonneg(p, "window_secs")?,
                file_size: get_opt_u64(p, "file_size")?,
                ratio,
                // Absent from an older server (D97).
                modified_between_reads: match p.get("modified_between_reads") {
                    None | Some(Value::Null) => false,
                    Some(_) => get_bool(p, "modified_between_reads")?,
                },
                process_count: match p.get("process_count") {
                    None | Some(Value::Null) => None,
                    Some(_) => Some(get_u32(p, "process_count")?),
                },
                suggestion: suggestion_from(p)?,
            }))
        }
        _ => Err("field kind has an unknown value".to_string()),
    }
}

/// The optional files of an alert and their window; absent or null (an older server) is none.
fn alert_files_from(o: &Obj) -> Result<(Vec<AlertFile>, u64), String> {
    if matches!(o.get("top_files"), None | Some(Value::Null)) {
        return Ok((Vec::new(), 0));
    }
    let files = get_arr(o, "top_files", MAX_ALERT_FILES)?
        .iter()
        .map(|v| {
            let f = obj(v, "alert file")?;
            Ok(AlertFile {
                path: get_str(f, "path")?.to_string(),
                read_bytes: get_u64(f, "read_bytes")?,
                write_bytes: get_u64(f, "write_bytes")?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok((files, get_u64(o, "top_files_secs")?))
}

fn alert_from(v: &Value) -> Result<Alert, String> {
    let o = obj(v, "alert")?;
    let (top_files, top_files_secs) = alert_files_from(o)?;
    Ok(Alert {
        key: get_str(o, "key")?.to_string(),
        severity: severity_from(get_str(o, "severity")?)?,
        code: code_from(get_str(o, "code")?)?,
        disk: get_u32(o, "disk")?,
        process: get_str(o, "process")?.to_string(),
        pid: get_u32(o, "pid")?,
        label: get_opt_str(o, "label")?,
        file: get_opt_str(o, "file")?,
        title: get_str(o, "title")?.to_string(),
        detail: get_str(o, "detail")?.to_string(),
        suggestion: get_opt_str(o, "suggestion")?,
        first_seen_ms: get_u64(o, "first_seen_ms")?,
        last_seen_ms: get_u64(o, "last_seen_ms")?,
        cache_served: cache_from(o)?,
        params: params_from(o)?,
        top_files,
        top_files_secs,
    })
}

/// JSON array -> `Alert`s.
pub fn alerts_from_json(v: &Value) -> Result<Vec<Alert>, String> {
    let a = v
        .as_array()
        .ok_or_else(|| "alerts must be an array".to_string())?;
    if a.len() > MAX_ALERTS {
        return Err(format!("more than {MAX_ALERTS} alerts"));
    }
    a.iter().map(alert_from).collect()
}

/// Most findings in one list.
pub const MAX_FINDINGS: usize = 500;

/// `FindingParams` -> JSON (D63): `kind` is the finding's code. Non-finite numbers become
/// null, a hidden name is null.
pub fn finding_params_to_json(p: &FindingParams) -> Value {
    let mut m = Map::new();
    m.insert("kind".into(), Value::from(p.code()));
    let name = |v: &Option<String>| v.as_deref().map_or(Value::Null, Value::from);
    match p {
        FindingParams::HighActiveTime {
            percent,
            warn_percent,
            crit_percent,
        } => {
            m.insert("percent".into(), num(*percent));
            m.insert("warn_percent".into(), num(*warn_percent));
            m.insert("crit_percent".into(), num(*crit_percent));
        }
        FindingParams::HighQueue { queue, warn, crit } => {
            m.insert("queue".into(), num(*queue));
            m.insert("warn".into(), num(*warn));
            m.insert("crit".into(), num(*crit));
        }
        FindingParams::HighLatency {
            ms,
            warn_ms,
            crit_ms,
        } => {
            m.insert("ms".into(), num(*ms));
            m.insert("warn_ms".into(), num(*warn_ms));
            m.insert("crit_ms".into(), num(*crit_ms));
        }
        FindingParams::LowFreeSpace {
            free_bytes,
            total_bytes,
            percent,
            warn_percent,
            crit_percent,
        } => {
            m.insert("free_bytes".into(), Value::from(*free_bytes));
            m.insert("total_bytes".into(), Value::from(*total_bytes));
            m.insert("percent".into(), Value::from(*percent));
            m.insert("warn_percent".into(), Value::from(*warn_percent));
            m.insert("crit_percent".into(), Value::from(*crit_percent));
        }
        FindingParams::ThroughputSpike {
            what,
            recent_bps,
            median_bps,
            recent_secs,
            earlier_secs,
            factor,
        } => {
            m.insert("what".into(), Value::from(what.as_str()));
            m.insert("recent_bps".into(), num(*recent_bps));
            m.insert("median_bps".into(), num(*median_bps));
            m.insert("recent_secs".into(), Value::from(*recent_secs));
            m.insert("earlier_secs".into(), Value::from(*earlier_secs));
            m.insert("factor".into(), num(*factor));
        }
        FindingParams::DominantProcess {
            process,
            pid,
            share_percent,
            disk_bps,
            window_secs,
        } => {
            m.insert("process".into(), name(process));
            m.insert("pid".into(), Value::from(*pid));
            m.insert("share_percent".into(), Value::from(*share_percent));
            m.insert("disk_bps".into(), num(*disk_bps));
            m.insert("window_secs".into(), Value::from(*window_secs));
        }
        FindingParams::SlowResponse {
            kind,
            name: n,
            pid,
            avg_ms,
            ops,
            threshold_ms,
        } => {
            m.insert("what".into(), Value::from(kind.as_str()));
            m.insert("name".into(), name(n));
            m.insert("pid".into(), Value::from(*pid));
            m.insert("avg_ms".into(), num(*avg_ms));
            m.insert("ops".into(), Value::from(*ops));
            m.insert("threshold_ms".into(), num(*threshold_ms));
        }
        FindingParams::DataQuality {
            lost,
            unnamed,
            unmapped,
        } => {
            m.insert("lost".into(), Value::from(*lost));
            m.insert("unnamed".into(), Value::from(*unnamed));
            m.insert("unmapped".into(), Value::from(*unmapped));
        }
        FindingParams::EtwUnavailable => {}
    }
    Value::Object(m)
}

/// `Finding`s -> a JSON array. `params` is additive: absent when `None`, so an older reader
/// sees the same JSON as before.
pub fn findings_to_json(f: &[Finding]) -> Value {
    Value::Array(
        f.iter()
            .map(|x| {
                let mut m = Map::new();
                m.insert("severity".into(), Value::from(x.severity.as_str()));
                m.insert("disk".into(), x.disk.map_or(Value::Null, Value::from));
                m.insert("code".into(), Value::from(x.code));
                m.insert("title".into(), Value::from(x.title.as_str()));
                m.insert("detail".into(), Value::from(x.detail.as_str()));
                if let Some(p) = &x.params {
                    m.insert("params".into(), finding_params_to_json(p));
                }
                Value::Object(m)
            })
            .collect(),
    )
}

fn finding_code_from(s: &str) -> Result<&'static str, String> {
    const CODES: [&str; 9] = [
        "high_active_time",
        "high_queue",
        "high_latency",
        "low_free_space",
        "throughput_spike",
        "dominant_process",
        "slow_file_response",
        "data_quality",
        "etw_unavailable",
    ];
    CODES
        .iter()
        .find(|c| **c == s)
        .copied()
        .ok_or_else(|| "field code has an unknown value".to_string())
}

/// A percentage count: at most 100.
fn get_pct(o: &Obj, name: &str) -> Result<u64, String> {
    let v = get_u64(o, name)?;
    if v > 100 {
        return Err(format!("field {name} must be at most 100"));
    }
    Ok(v)
}

/// The optional `params` object of a finding; absent or null (an older peer) is `None`. A
/// `kind` that is not the finding's `code` is refused.
fn finding_params_from(o: &Obj, code: &str) -> Result<Option<FindingParams>, String> {
    let p = match o.get("params") {
        None | Some(Value::Null) => return Ok(None),
        Some(p) => obj(p, "params")?,
    };
    let kind = get_str(p, "kind")?;
    if kind != code {
        return Err("field kind does not match the code".to_string());
    }
    let out = match kind {
        "high_active_time" => FindingParams::HighActiveTime {
            percent: get_nonneg(p, "percent")?,
            warn_percent: get_nonneg(p, "warn_percent")?,
            crit_percent: get_nonneg(p, "crit_percent")?,
        },
        "high_queue" => FindingParams::HighQueue {
            queue: get_nonneg(p, "queue")?,
            warn: get_nonneg(p, "warn")?,
            crit: get_nonneg(p, "crit")?,
        },
        "high_latency" => FindingParams::HighLatency {
            ms: get_nonneg(p, "ms")?,
            warn_ms: get_nonneg(p, "warn_ms")?,
            crit_ms: get_nonneg(p, "crit_ms")?,
        },
        "low_free_space" => FindingParams::LowFreeSpace {
            free_bytes: get_u64(p, "free_bytes")?,
            total_bytes: get_u64(p, "total_bytes")?,
            percent: get_pct(p, "percent")?,
            warn_percent: get_pct(p, "warn_percent")?,
            crit_percent: get_pct(p, "crit_percent")?,
        },
        "throughput_spike" => FindingParams::ThroughputSpike {
            what: match get_str(p, "what")? {
                "read" => SpikeKind::Read,
                "write" => SpikeKind::Write,
                _ => return Err("field what has an unknown value".to_string()),
            },
            recent_bps: get_nonneg(p, "recent_bps")?,
            median_bps: get_nonneg(p, "median_bps")?,
            recent_secs: get_u64(p, "recent_secs")?,
            earlier_secs: get_u64(p, "earlier_secs")?,
            factor: get_nonneg(p, "factor")?,
        },
        "dominant_process" => FindingParams::DominantProcess {
            process: get_opt_str(p, "process")?,
            pid: get_u32(p, "pid")?,
            share_percent: get_pct(p, "share_percent")?,
            disk_bps: get_nonneg(p, "disk_bps")?,
            window_secs: get_u64(p, "window_secs")?,
        },
        "slow_file_response" => FindingParams::SlowResponse {
            kind: match get_str(p, "what")? {
                "process" => SlowKind::Process,
                "file" => SlowKind::File,
                _ => return Err("field what has an unknown value".to_string()),
            },
            name: get_opt_str(p, "name")?,
            pid: get_u32(p, "pid")?,
            avg_ms: get_nonneg(p, "avg_ms")?,
            ops: get_u64(p, "ops")?,
            threshold_ms: get_nonneg(p, "threshold_ms")?,
        },
        "data_quality" => FindingParams::DataQuality {
            lost: get_u64(p, "lost")?,
            unnamed: get_u64(p, "unnamed")?,
            unmapped: get_u64(p, "unmapped")?,
        },
        "etw_unavailable" => FindingParams::EtwUnavailable,
        _ => return Err("field kind has an unknown value".to_string()),
    };
    Ok(Some(out))
}

fn finding_from(v: &Value) -> Result<Finding, String> {
    let o = obj(v, "finding")?;
    let code = finding_code_from(get_str(o, "code")?)?;
    Ok(Finding {
        severity: severity_from(get_str(o, "severity")?)?,
        disk: get_opt_u64(o, "disk")?
            .map(|d| u32::try_from(d).map_err(|_| "field disk is out of range".to_string()))
            .transpose()?,
        code,
        title: get_str(o, "title")?.to_string(),
        detail: get_str(o, "detail")?.to_string(),
        params: finding_params_from(o, code)?,
    })
}

/// A JSON array -> `Finding`s. Hostile input is an error, never a panic.
pub fn findings_from_json(v: &Value) -> Result<Vec<Finding>, String> {
    let a = v.as_array().ok_or("findings must be an array")?;
    if a.len() > MAX_FINDINGS {
        return Err("findings: too many entries".to_string());
    }
    a.iter().map(finding_from).collect()
}
