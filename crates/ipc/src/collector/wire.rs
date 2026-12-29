//! The responses of the collector protocol (D75): writing them within the line limit, and reading
//! them defensively. This data is NOT redacted: it holds the process names and full file paths of
//! everything on the machine.

use super::proto::{Fault, MAX_ROWS_PER_POLL, PROTOCOL, ROLE_SERVER};
use crate::MAX_LINE_BYTES;
use diskwatch_core::delta::{MAX_PATH_BYTES, MAX_PROCESS_BYTES, MAX_VOLUME_BYTES};
use diskwatch_core::{Counters, DeltaRow, KindTally, Tally};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Room kept in a response for everything but rows and names.
const ENVELOPE_BYTES: usize = 4096;
/// A row is 12 numbers of at most 20 digits, their commas and the brackets.
const ROW_BYTES: usize = 12 * 21 + 2;
/// How far ahead of the client's clock a row may be, and how far behind its history.
pub const CLOCK_SLACK_SECS: u64 = 5;
/// How far apart the two clocks must be before the rows are moved to the client's: less is
/// within what the views wait for, and moving would only make the seconds jitter.
const CLOCK_SHIFT_MIN_MS: u128 = 2000;

/// Seconds to add to a collector's row to put it on the client's clock. Each process reads the
/// system time once, so a time change between the two starts leaves them apart for good.
fn clock_shift_secs(client_now_ms: u64, server_now_ms: u64) -> i128 {
    let offset = i128::from(client_now_ms) - i128::from(server_now_ms);
    if offset.unsigned_abs() < CLOCK_SHIFT_MIN_MS {
        return 0;
    }
    // to the nearest second
    (offset + 500 * offset.signum()) / 1000
}

/// The collector's quality counters. Numbers only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WireStats {
    /// Events ETW lost; `None` when unknown.
    pub etw_lost: Option<u64>,
    /// Events dropped inside the collector (full channel).
    pub channel_drops: u64,
    pub unnamed: u64,
    pub unmapped: u64,
    pub name_evictions: u64,
    /// Operations folded into `<other>`, and dropped, by the delta buffer.
    pub folded: u64,
    pub dropped: u64,
    pub not_attributable: KindTally,
}

/// What one `poll` brought.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PollData {
    pub rows: Vec<DeltaRow>,
    /// More rows are waiting.
    pub more: bool,
    pub stats: WireStats,
    /// Rows left out because their second is outside the client's history (or ahead of its
    /// clock).
    pub skipped: u64,
}

/// Bytes `s` takes as a JSON string, as `serde_json` writes it (quotes included).
pub fn json_str_len(s: &str) -> usize {
    s.bytes()
        .map(|b| match b {
            b'"' | b'\\' | 0x08 | 0x09 | 0x0a | 0x0c | 0x0d => 2,
            0..=0x1f => 6,
            _ => 1,
        })
        .fold(2, usize::saturating_add)
}

/// Counts the bytes a response will need, so the rows taken from the buffer fit in one line.
pub struct Budget {
    left: usize,
    /// The names already in the process, file and volume tables.
    names: [HashSet<Arc<str>>; 3],
}

impl Default for Budget {
    fn default() -> Self {
        Self::new(MAX_LINE_BYTES.saturating_sub(ENVELOPE_BYTES))
    }
}

impl Budget {
    pub fn new(bytes: usize) -> Self {
        Self {
            left: bytes,
            names: Default::default(),
        }
    }

    /// Account for `row` if it still fits; false (and nothing accounted) when it does not.
    pub fn fits(&mut self, row: &DeltaRow) -> bool {
        let parts = [Some(&row.process), row.file.as_ref(), row.volume.as_ref()];
        let mut need = ROW_BYTES;
        for (set, name) in self.names.iter().zip(parts) {
            if let Some(n) = name.filter(|n| !set.contains(*n)) {
                need = need.saturating_add(json_str_len(n)).saturating_add(1);
            }
        }
        let Some(left) = self.left.checked_sub(need) else {
            return false;
        };
        self.left = left;
        for (set, name) in self.names.iter_mut().zip(parts) {
            if let Some(n) = name {
                set.insert(n.clone());
            }
        }
        true
    }
}

#[derive(Default)]
struct Table {
    list: Vec<Value>,
    index: HashMap<Arc<str>, usize>,
}

impl Table {
    fn id(&mut self, s: &Arc<str>) -> usize {
        if let Some(i) = self.index.get(s) {
            return *i;
        }
        let i = self.list.len();
        self.list.push(Value::from(&**s));
        self.index.insert(s.clone(), i);
        i
    }
}

fn tallies(t: &KindTally) -> [&Tally; 5] {
    [&t.local, &t.network, &t.virtual_, &t.removable, &t.unknown]
}

fn line(v: &Value) -> Vec<u8> {
    let mut out = v.to_string().into_bytes();
    out.push(b'\n');
    out
}

pub fn hello_response(build: &str, session: u64) -> Vec<u8> {
    line(
        &json!({"ok": true, "app": "diskwatch", "role": ROLE_SERVER, "protocol": PROTOCOL,
        "build": build, "session": session}),
    )
}

/// The refusal codes of the server.
pub fn refusal(code: &str) -> Vec<u8> {
    line(&json!({"ok": false, "code": code, "protocol": PROTOCOL}))
}

pub fn bye_response() -> Vec<u8> {
    line(&json!({"ok": true}))
}

pub fn poll_response(
    seq: u64,
    now_ms: u64,
    rows: &[DeltaRow],
    more: bool,
    stats: &WireStats,
) -> Vec<u8> {
    let (mut procs, mut files, mut vols) = (Table::default(), Table::default(), Table::default());
    let rows: Vec<Value> = rows
        .iter()
        .map(|r| {
            let c = &r.counters;
            json!([
                r.sec,
                r.disk,
                r.volume.as_ref().map(|v| vols.id(v)),
                r.pid,
                procs.id(&r.process),
                r.file.as_ref().map(|f| files.id(f)),
                c.read_bytes,
                c.write_bytes,
                c.read_ops,
                c.write_ops,
                c.latency_us_sum,
                c.latency_ops
            ])
        })
        .collect();
    let na: Vec<Value> = tallies(&stats.not_attributable)
        .iter()
        .map(|t| json!([t.events, t.bytes]))
        .collect();
    let mut o = Map::new();
    o.insert("ok".into(), Value::Bool(true));
    o.insert("seq".into(), seq.into());
    o.insert("now_ms".into(), now_ms.into());
    o.insert("procs".into(), Value::Array(procs.list));
    o.insert("files".into(), Value::Array(files.list));
    o.insert("vols".into(), Value::Array(vols.list));
    o.insert("rows".into(), Value::Array(rows));
    o.insert("more".into(), Value::Bool(more));
    o.insert(
        "stats".into(),
        json!({"etw_lost": stats.etw_lost, "channel_drops": stats.channel_drops,
            "unnamed": stats.unnamed, "unmapped": stats.unmapped,
            "name_evictions": stats.name_evictions, "folded": stats.folded,
            "dropped": stats.dropped, "na": na}),
    );
    line(&Value::Object(o))
}

const BAD: Fault = Fault::BadData;

/// The response object when `ok` is true; the refusal as a `Fault` when it is false. The other
/// side's text is never kept.
pub fn parse_response(bytes: &[u8]) -> Result<Value, Fault> {
    let v: Value = serde_json::from_slice(bytes).map_err(|_| BAD)?;
    match v.get("ok").and_then(Value::as_bool) {
        Some(true) => Ok(v),
        Some(false) => Err(match v.get("code").and_then(Value::as_str) {
            Some("version") => Fault::Version(v.get("protocol").and_then(Value::as_u64)),
            Some("etw") => Fault::EtwFailed,
            Some("feed") => Fault::TraceLost,
            _ => Fault::Refused,
        }),
        None => Err(BAD),
    }
}

/// The session number of a good `hello` response.
pub fn parse_hello(bytes: &[u8]) -> Result<u64, Fault> {
    let v = parse_response(bytes)?;
    if v.get("app").and_then(Value::as_str) != Some("diskwatch")
        || v.get("role").and_then(Value::as_str) != Some(ROLE_SERVER)
    {
        return Err(BAD);
    }
    let protocol = v.get("protocol").and_then(Value::as_u64).ok_or(BAD)?;
    if protocol != PROTOCOL {
        return Err(Fault::Version(Some(protocol)));
    }
    v.get("session").and_then(Value::as_u64).ok_or(BAD)
}

fn field<'a>(v: &'a Value, key: &str) -> Result<&'a Value, Fault> {
    v.get(key).ok_or(BAD)
}

fn int(v: &Value) -> Result<u64, Fault> {
    v.as_u64().ok_or(BAD)
}

fn array(v: &Value, max: usize) -> Result<&[Value], Fault> {
    let a = v.as_array().ok_or(BAD)?;
    if a.len() > max {
        return Err(BAD);
    }
    Ok(a)
}

fn names(v: &Value, key: &str, max_bytes: usize) -> Result<Vec<Arc<str>>, Fault> {
    array(field(v, key)?, MAX_ROWS_PER_POLL)?
        .iter()
        .map(|s| {
            s.as_str()
                .filter(|s| s.len() <= max_bytes)
                .map(Arc::from)
                .ok_or(BAD)
        })
        .collect()
}

fn pick(table: &[Arc<str>], v: &Value) -> Result<Arc<str>, Fault> {
    usize::try_from(int(v)?)
        .ok()
        .and_then(|i| table.get(i))
        .cloned()
        .ok_or(BAD)
}

fn optional(table: &[Arc<str>], v: &Value) -> Result<Option<Arc<str>>, Fault> {
    if v.is_null() {
        Ok(None)
    } else {
        pick(table, v).map(Some)
    }
}

fn parse_stats(v: &Value) -> Result<WireStats, Fault> {
    let n = |k: &str| int(field(v, k)?);
    let lost = field(v, "etw_lost")?;
    let na = array(field(v, "na")?, 5)?;
    let tally = |i: usize| -> Result<Tally, Fault> {
        match na.get(i).map(|t| array(t, 2)).ok_or(BAD)?? {
            [events, bytes] => Ok(Tally {
                events: int(events)?,
                bytes: int(bytes)?,
            }),
            _ => Err(BAD),
        }
    };
    Ok(WireStats {
        etw_lost: if lost.is_null() {
            None
        } else {
            Some(int(lost)?)
        },
        channel_drops: n("channel_drops")?,
        unnamed: n("unnamed")?,
        unmapped: n("unmapped")?,
        name_evictions: n("name_evictions")?,
        folded: n("folded")?,
        dropped: n("dropped")?,
        not_attributable: KindTally {
            local: tally(0)?,
            network: tally(1)?,
            virtual_: tally(2)?,
            removable: tally(3)?,
            unknown: tally(4)?,
        },
    })
}

/// Read the answer to `poll` number `seq`. Every field is type-checked and capped; anything off
/// refuses the whole response. The rows' seconds are moved to the client's clock when the
/// collector's `now_ms` differs from it. A row whose second is then not within the client's
/// history (with a little clock slack) is left out and counted: a far future second would empty the ring.
pub fn parse_poll(
    bytes: &[u8],
    seq: u64,
    client_now_ms: u64,
    history_secs: u64,
) -> Result<PollData, Fault> {
    let v = parse_response(bytes)?;
    if int(field(&v, "seq")?)? != seq {
        return Err(BAD);
    }
    let shift = clock_shift_secs(client_now_ms, int(field(&v, "now_ms")?)?);
    let procs = names(&v, "procs", MAX_PROCESS_BYTES)?;
    let files = names(&v, "files", MAX_PATH_BYTES)?;
    let vols = names(&v, "vols", MAX_VOLUME_BYTES)?;
    let now = client_now_ms / 1000;
    let oldest = now.saturating_sub(history_secs.saturating_add(CLOCK_SLACK_SECS));
    let newest = now.saturating_add(CLOCK_SLACK_SECS);
    let mut out = PollData {
        more: field(&v, "more")?.as_bool().ok_or(BAD)?,
        stats: parse_stats(field(&v, "stats")?)?,
        ..PollData::default()
    };
    for row in array(field(&v, "rows")?, MAX_ROWS_PER_POLL)? {
        let [sec, disk, vol, pid, proc_, file, rb, wb, ro, wo, ls, ln] = array(row, 12)? else {
            return Err(BAD);
        };
        let shifted = (i128::from(int(sec)?) + shift).clamp(0, i128::from(u64::MAX));
        let row = DeltaRow {
            sec: u64::try_from(shifted).map_err(|_| BAD)?,
            disk: u32::try_from(int(disk)?).map_err(|_| BAD)?,
            volume: optional(&vols, vol)?,
            pid: u32::try_from(int(pid)?).map_err(|_| BAD)?,
            process: pick(&procs, proc_)?,
            file: optional(&files, file)?,
            counters: Counters {
                read_bytes: int(rb)?,
                write_bytes: int(wb)?,
                read_ops: int(ro)?,
                write_ops: int(wo)?,
                latency_us_sum: int(ls)?,
                latency_ops: int(ln)?,
            },
        };
        if row.sec < oldest || row.sec > newest {
            out.skipped = out.skipped.saturating_add(1);
        } else {
            out.rows.push(row);
        }
    }
    Ok(out)
}
