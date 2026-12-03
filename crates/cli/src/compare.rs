//! `diskwatch compare a.json b.json` (D72): the differences between two JSON captures written
//! by `export` (D68) or the GUI's "Export history...": per disk, volume, process and file.
//! The files are untrusted input: size, nesting depth and row counts are limited, every number
//! must be a non-negative integer, and nothing is written anywhere. File paths appear only
//! when both captures contain them.

use crate::render::{human_bytes, printable};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

/// Largest accepted capture file.
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Deepest accepted nesting; the export format needs 7.
pub const MAX_DEPTH: usize = 16;
/// Most disk entries, and most rows in one list.
const MAX_DISKS: usize = 1024;
const MAX_ROWS: usize = 100_000;
/// Longest process name or path (the Windows limit is 32767).
const MAX_NAME: usize = 32_768;
/// Longest volume name; diskwatch writes `C:` or `\Device\HarddiskVolumeN`. A volume is part of
/// the key of every row of its disk and of every printed line, so it must stay short.
const MAX_VOLUME: usize = 260;

/// Read and written bytes of one thing in one capture.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Io {
    pub read: u64,
    pub write: u64,
}

impl Io {
    fn add(&mut self, o: Io) {
        self.read = self.read.saturating_add(o.read);
        self.write = self.write.saturating_add(o.write);
    }
}

/// A disk, or one volume of a disk when the capture was made with `--volume`.
type Scope = (u32, Option<Arc<str>>);
/// A scope and a lower-cased name (process image or file path).
type NameKey = (Scope, String);

/// The comparable content of one capture file.
#[derive(Debug, Default)]
pub struct Capture {
    pub window_secs: u64,
    pub paths_included: bool,
    pub lost_events: u64,
    pub late_dropped: u64,
    disks: BTreeMap<Scope, Io>,
    volumes: BTreeMap<(u32, String), Io>,
    processes: BTreeMap<NameKey, (String, Io)>,
    files: BTreeMap<NameKey, (String, Io)>,
}

/// Reject input nested deeper than `MAX_DEPTH` before it reaches the JSON parser.
fn check_depth(text: &str) -> Result<(), String> {
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    for b in text.bytes() {
        if in_string {
            match b {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > MAX_DEPTH {
                    return Err(format!("nested deeper than {MAX_DEPTH} levels"));
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

fn object<'a>(v: &'a Value, at: &str) -> Result<&'a Map<String, Value>, String> {
    v.as_object().ok_or_else(|| format!("{at}: not an object"))
}

fn field<'a>(o: &'a Map<String, Value>, name: &str, at: &str) -> Result<&'a Value, String> {
    o.get(name)
        .ok_or_else(|| format!("{at}: `{name}` is missing"))
}

fn number(o: &Map<String, Value>, name: &str, at: &str) -> Result<u64, String> {
    field(o, name, at)?
        .as_u64()
        .ok_or_else(|| format!("{at}.{name}: not a non-negative integer"))
}

fn flag(o: &Map<String, Value>, name: &str, at: &str) -> Result<bool, String> {
    field(o, name, at)?
        .as_bool()
        .ok_or_else(|| format!("{at}.{name}: not true or false"))
}

fn text<'a>(o: &'a Map<String, Value>, name: &str, at: &str) -> Result<&'a str, String> {
    short_text(o, name, MAX_NAME, at)
}

fn short_text<'a>(
    o: &'a Map<String, Value>,
    name: &str,
    max: usize,
    at: &str,
) -> Result<&'a str, String> {
    field(o, name, at)?
        .as_str()
        .filter(|s| s.len() <= max)
        .ok_or_else(|| format!("{at}.{name}: not a text of at most {max} bytes"))
}

fn volume_text(o: &Map<String, Value>, at: &str) -> Result<String, String> {
    Ok(short_text(o, "volume", MAX_VOLUME, at)?.to_uppercase())
}

fn list<'a>(
    o: &'a Map<String, Value>,
    name: &str,
    max: usize,
    at: &str,
) -> Result<&'a [Value], String> {
    let l = field(o, name, at)?
        .as_array()
        .ok_or_else(|| format!("{at}.{name}: not a list"))?;
    if l.len() > max {
        return Err(format!("{at}.{name}: more than {max} entries"));
    }
    Ok(l)
}

fn io(o: &Map<String, Value>, name: &str, at: &str) -> Result<Io, String> {
    let at_c = format!("{at}.{name}");
    let c = object(field(o, name, at)?, &at_c)?;
    Ok(Io {
        read: number(c, "read_bytes", &at_c)?,
        write: number(c, "write_bytes", &at_c)?,
    })
}

/// Add the rows of one list, summing the rows that share a name (several pids, or several
/// processes using one file).
fn rows(
    into: &mut BTreeMap<NameKey, (String, Io)>,
    scope: &Scope,
    o: &Map<String, Value>,
    list_name: &str,
    name_field: &str,
    at: &str,
) -> Result<(), String> {
    for (i, row) in list(o, list_name, MAX_ROWS, at)?.iter().enumerate() {
        let at = format!("{at}.{list_name}[{i}]");
        let row = object(row, &at)?;
        let name = text(row, name_field, &at)?;
        let counters = io(row, "counters", &at)?;
        into.entry((scope.clone(), name.to_lowercase()))
            .or_insert_with(|| (name.to_string(), Io::default()))
            .1
            .add(counters);
    }
    Ok(())
}

/// Parse the JSON of one capture. Errors name the place, never echo file content.
pub fn parse(content: &[u8]) -> Result<Capture, String> {
    if content.starts_with(&[0xFF, 0xFE]) || content.starts_with(&[0xFE, 0xFF]) {
        return Err(
            "the file is UTF-16 (a PowerShell `>` redirect does that); write it with \
             `diskwatch export --output <file>`"
                .to_string(),
        );
    }
    let content = content.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(content);
    let content = std::str::from_utf8(content).map_err(|_| "not UTF-8 text".to_string())?;
    if content.starts_with("disk,kind,") {
        return Err("this is a CSV export; compare needs --format json".to_string());
    }
    check_depth(content)?;
    let doc: Value = serde_json::from_str(content)
        .map_err(|e| format!("not valid JSON (line {}, column {})", e.line(), e.column()))?;
    let top = object(&doc, "top level")?;
    let mut c = Capture {
        window_secs: number(top, "window_secs", "top level")?,
        paths_included: flag(top, "paths_included", "top level")?,
        lost_events: number(top, "lost_events", "top level")?,
        late_dropped: number(top, "late_dropped", "top level")?,
        ..Capture::default()
    };
    for (i, d) in list(top, "disks", MAX_DISKS, "top level")?
        .iter()
        .enumerate()
    {
        let at = format!("disks[{i}]");
        let d = object(d, &at)?;
        let disk =
            u32::try_from(number(d, "disk", &at)?).map_err(|_| format!("{at}.disk: too large"))?;
        let volume = match field(d, "volume", &at)? {
            Value::Null => None,
            _ => Some(Arc::<str>::from(volume_text(d, &at)?)),
        };
        let scope: Scope = (disk, volume);
        let totals = io(d, "totals", &at)?;
        if c.disks.insert(scope.clone(), totals).is_some() {
            return Err(format!("{at}: this disk is listed twice"));
        }
        if let Some(v) = &scope.1 {
            c.volumes.insert((disk, v.to_string()), totals);
        }
        for (j, v) in list(d, "volumes", MAX_DISKS, &at)?.iter().enumerate() {
            let at = format!("{at}.volumes[{j}]");
            let v = object(v, &at)?;
            let name = volume_text(v, &at)?;
            let totals = io(v, "totals", &at)?;
            c.volumes.entry((disk, name)).or_default().add(totals);
        }
        rows(&mut c.processes, &scope, d, "processes", "process", &at)?;
        let files = list(d, "files", MAX_ROWS, &at)?;
        if !c.paths_included && !files.is_empty() {
            return Err(format!(
                "{at}.files: rows present although paths_included is false"
            ));
        }
        rows(&mut c.files, &scope, d, "files", "path", &at)?;
    }
    Ok(c)
}

/// Read at most `max` bytes of a regular file.
fn read_limited(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("cannot open: {e}"))?;
    let meta = file.metadata().map_err(|e| format!("cannot read: {e}"))?;
    if !meta.is_file() {
        return Err("not a regular file".to_string());
    }
    let too_big = || {
        format!(
            "larger than {} (export with --summary to leave out the history)",
            human_bytes(max as f64)
        )
    };
    if meta.len() > max {
        return Err(too_big());
    }
    let mut out = Vec::new();
    // The file can grow after the check: never read more than the limit plus one byte.
    file.take(max.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| format!("cannot read: {e}"))?;
    if u64::try_from(out.len()).map_or(true, |n| n > max) {
        return Err(too_big());
    }
    Ok(out)
}

/// Read and parse one capture file.
pub fn load(path: &Path) -> Result<Capture, String> {
    read_limited(path, MAX_FILE_BYTES)
        .and_then(|b| parse(&b))
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// How the comparison is printed.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Rows per section, biggest change first.
    pub count: usize,
    /// Divide every number by its capture's window (for captures of different lengths).
    pub per_second: bool,
}

/// One line of a section: `None` means the thing is not in that capture.
struct Line {
    name: String,
    a: Option<Io>,
    b: Option<Io>,
}

impl Line {
    fn change(&self, scale: (f64, f64)) -> (f64, f64) {
        let (a, b) = (self.a.unwrap_or_default(), self.b.unwrap_or_default());
        let diff = |x: u64, y: u64| {
            if scale == (1.0, 1.0) {
                // Exact for whole bytes, however large the two numbers are.
                (i128::from(y) - i128::from(x)) as f64
            } else {
                y as f64 / scale.1 - x as f64 / scale.0
            }
        };
        (diff(a.read, b.read), diff(a.write, b.write))
    }
}

fn join<K: Ord + Clone>(
    a: &BTreeMap<K, Io>,
    b: &BTreeMap<K, Io>,
    name: impl Fn(&K) -> String,
) -> Vec<Line> {
    let mut keys: Vec<&K> = a.keys().chain(b.keys()).collect();
    keys.sort();
    keys.dedup();
    keys.into_iter()
        .map(|k| Line {
            name: name(k),
            a: a.get(k).copied(),
            b: b.get(k).copied(),
        })
        .collect()
}

fn scope_text((disk, volume): &Scope) -> String {
    match volume {
        Some(v) => format!("disk {disk} {}", printable(v, false)),
        None => format!("disk {disk}"),
    }
}

fn join_named(
    a: &BTreeMap<NameKey, (String, Io)>,
    b: &BTreeMap<NameKey, (String, Io)>,
) -> Vec<Line> {
    // Borrowed keys: a capture may hold many long names.
    fn plain(m: &BTreeMap<NameKey, (String, Io)>) -> BTreeMap<&NameKey, Io> {
        m.iter().map(|(k, v)| (k, v.1)).collect()
    }
    join(&plain(a), &plain(b), |&k| {
        let shown = b.get(k).or_else(|| a.get(k)).map_or("", |v| v.0.as_str());
        format!("{}  {}", scope_text(&k.0), printable(shown, false))
    })
}

fn amount(v: u64, secs: f64, per_second: bool) -> String {
    if per_second {
        format!("{}/s", human_bytes(v as f64 / secs))
    } else {
        human_bytes(v as f64)
    }
}

fn signed(v: f64, per_second: bool) -> String {
    let unit = if per_second { "/s" } else { "" };
    if v > 0.0 {
        format!("+{}{unit}", human_bytes(v))
    } else if v < 0.0 {
        format!("-{}{unit}", human_bytes(-v))
    } else {
        format!("0 B{unit}")
    }
}

fn section(title: &str, mut lines: Vec<Line>, scale: (f64, f64), o: &Options) -> String {
    let size = |l: &Line| {
        let (r, w) = l.change(scale);
        r.abs() + w.abs()
    };
    // Biggest change first; names break ties so the order is stable.
    lines.sort_by(|x, y| {
        size(y)
            .total_cmp(&size(x))
            .then_with(|| x.name.cmp(&y.name))
    });
    let total = lines.len();
    lines.truncate(o.count);
    let mut out = format!(
        "\n== {title}\n{:>12} {:>12} {:>13} {:>12} {:>12} {:>13}  NAME\n",
        "READ A", "READ B", "CHANGE", "WRITE A", "WRITE B", "CHANGE"
    );
    for l in &lines {
        let (dr, dw) = l.change(scale);
        let cell = |side: Option<Io>, secs: f64, pick: fn(Io) -> u64| {
            side.map_or_else(|| "-".to_string(), |v| amount(pick(v), secs, o.per_second))
        };
        let mark = match (l.a, l.b) {
            (None, _) => "  [only in B]",
            (_, None) => "  [only in A]",
            _ => "",
        };
        out.push_str(&format!(
            "{:>12} {:>12} {:>13} {:>12} {:>12} {:>13}  {}{mark}\n",
            cell(l.a, scale.0, |v| v.read),
            cell(l.b, scale.1, |v| v.read),
            signed(dr, o.per_second),
            cell(l.a, scale.0, |v| v.write),
            cell(l.b, scale.1, |v| v.write),
            signed(dw, o.per_second),
            l.name
        ));
    }
    if total > lines.len() {
        out.push_str(&format!(
            "   ({} more rows with smaller changes; see --count)\n",
            total - lines.len()
        ));
    }
    if total == 0 {
        out.push_str("   (no rows)\n");
    }
    out
}

/// The whole comparison as text.
pub fn render(a: &Capture, b: &Capture, o: &Options) -> Result<String, String> {
    if o.per_second && (a.window_secs == 0 || b.window_secs == 0) {
        return Err("--per-second needs a window_secs above zero in both captures".to_string());
    }
    let scale = if o.per_second {
        (a.window_secs as f64, b.window_secs as f64)
    } else {
        (1.0, 1.0)
    };
    let mut out = format!(
        "A: window {}s   B: window {}s   (change = B - A)\n",
        a.window_secs, b.window_secs
    );
    if a.window_secs != b.window_secs && !o.per_second {
        out.push_str("note: the windows differ; --per-second compares rates instead of totals\n");
    }
    for (name, c) in [("A", a), ("B", b)] {
        if c.lost_events > 0 || c.late_dropped > 0 {
            out.push_str(&format!(
                "note: {name} is incomplete: {} lost events, {} late events dropped\n",
                c.lost_events, c.late_dropped
            ));
        }
    }
    let kinds = |c: &Capture| {
        c.disks
            .keys()
            .map(|k| k.1.clone())
            .collect::<std::collections::BTreeSet<_>>()
    };
    if !a.disks.is_empty() && !b.disks.is_empty() && kinds(a) != kinds(b) {
        out.push_str(
            "note: the captures cover different volumes (--volume); only equal scopes are paired\n",
        );
    }
    out.push_str(&section(
        "Disks",
        join(&a.disks, &b.disks, scope_text),
        scale,
        o,
    ));
    out.push_str(&section(
        "Volumes",
        join(&a.volumes, &b.volumes, |(d, v)| {
            format!("disk {d}  {}", printable(v, false))
        }),
        scale,
        o,
    ));
    out.push_str(
        "\nProcess and file rows are the top rows each export kept: a row in one capture only\n\
         may just be below the other's --top limit.\n",
    );
    out.push_str(&section(
        "Processes",
        join_named(&a.processes, &b.processes),
        scale,
        o,
    ));
    if a.paths_included && b.paths_included {
        out.push_str(&section("Files", join_named(&a.files, &b.files), scale, o));
    } else {
        out.push_str(
            "\nFiles are not compared: both captures need file paths (export --include-paths).\n",
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::export::{to_json, ExportOptions};
    use diskwatch_core::{Aggregator, Config, Filter, IoEvent, IoKind, SortBy};
    use std::sync::Arc;

    /// A real export of `events` (disk, volume, pid, process, file, kind, bytes).
    fn export(
        events: &[(u32, &str, u32, &str, &str, IoKind, u64)],
        secs: u64,
        include_paths: bool,
        volume: Option<&str>,
    ) -> String {
        let mut a = Aggregator::new(Config::default());
        for (disk, vol, pid, process, file, kind, bytes) in events {
            a.record(&IoEvent {
                ts_ms: 2_000,
                disk: *disk,
                pid: *pid,
                process: Arc::from(*process),
                file: Some(Arc::from(*file)),
                kind: *kind,
                bytes: *bytes,
                latency_us: None,
                volume: Some(Arc::from(*vol)),
            });
        }
        to_json(
            &a,
            &ExportOptions {
                now_ms: 2_000,
                secs,
                top: 50,
                by: SortBy::Bytes,
                filter: Filter::default(),
                disk: None,
                volume: volume.map(str::to_string),
                include_paths,
                summary: false,
                lost_events: 0,
            },
        )
    }

    fn before(paths: bool) -> String {
        export(
            &[
                (0, "C:", 1, "app.exe", r"C:\d\a.bin", IoKind::Read, 1024),
                (0, "C:", 2, "App.exe", r"C:\D\A.bin", IoKind::Read, 1024),
                (0, "C:", 3, "gone.exe", r"C:\d\gone", IoKind::Write, 10),
            ],
            10,
            paths,
            None,
        )
    }

    fn after(paths: bool) -> String {
        export(
            &[
                (0, "C:", 9, "app.exe", r"C:\d\a.bin", IoKind::Read, 5120),
                (1, "E:", 4, "new.exe", r"E:\n", IoKind::Write, 3072),
            ],
            20,
            paths,
            None,
        )
    }

    const TOTALS: Options = Options {
        count: 20,
        per_second: false,
    };

    fn compared(a: &str, b: &str, o: &Options) -> String {
        render(
            &parse(a.as_bytes()).unwrap(),
            &parse(b.as_bytes()).unwrap(),
            o,
        )
        .unwrap()
    }

    fn row<'a>(text: &'a str, section: &str, name: &str) -> &'a str {
        let start = text.find(&format!("== {section}\n")).expect(section);
        text[start..]
            .lines()
            .skip(2)
            .take_while(|l| !l.is_empty())
            .find(|l| l.contains(name))
            .unwrap_or_else(|| panic!("{name} not in {section}:\n{text}"))
    }

    fn cells(line: &str) -> String {
        line.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn real_exports_compare_per_disk_volume_process_and_file() {
        let t = compared(&before(true), &after(true), &TOTALS);
        assert_eq!(
            cells(row(&t, "Disks", "disk 0")),
            "2.0 KB 5.0 KB +3.0 KB 10 B 0 B -10 B disk 0"
        );
        assert_eq!(
            cells(row(&t, "Disks", "disk 1")),
            "- 0 B 0 B - 3.0 KB +3.0 KB disk 1 [only in B]"
        );
        assert!(row(&t, "Volumes", "E:").contains("+3.0 KB"), "{t}");
        // pids differ between captures: processes pair by name, whatever its case
        let app = cells(row(&t, "Processes", "app.exe"));
        assert!(app.starts_with("2.0 KB 5.0 KB +3.0 KB"), "{app}");
        assert!(!app.contains("only"), "{app}");
        assert!(row(&t, "Processes", "gone.exe").contains("[only in A]"));
        assert!(row(&t, "Processes", "new.exe").contains("[only in B]"));
        let file = cells(row(&t, "Files", r"a.bin"));
        assert!(file.starts_with("2.0 KB 5.0 KB +3.0 KB"), "{file}");
        assert!(t.contains("windows differ"), "{t}");
    }

    #[test]
    fn per_second_divides_each_side_by_its_own_window() {
        let o = Options {
            count: 20,
            per_second: true,
        };
        let t = compared(&before(false), &after(false), &o);
        // 2048 B over 10 s against 5120 B over 20 s
        assert!(
            cells(row(&t, "Disks", "disk 0")).starts_with("205 B/s 256 B/s +51 B/s"),
            "{t}"
        );
        assert!(!t.contains("windows differ"), "{t}");
        let zero = before(false).replace("\"window_secs\": 10", "\"window_secs\": 0");
        let z = parse(zero.as_bytes()).unwrap();
        assert!(render(&z, &z, &o).is_err());
        assert!(render(&z, &z, &TOTALS).is_ok());
    }

    #[test]
    fn paths_appear_only_when_both_inputs_have_them() {
        for (a, b) in [
            (before(false), after(false)),
            (before(true), after(false)),
            (before(false), after(true)),
        ] {
            let t = compared(&a, &b, &TOTALS);
            assert!(t.contains("Files are not compared"), "{t}");
            assert!(!t.contains(r"a.bin") && !t.contains(r"E:\n"), "{t}");
        }
        let t = compared(&before(true), &after(true), &TOTALS);
        assert!(t.contains("a.bin"));
    }

    #[test]
    fn count_keeps_the_biggest_changes() {
        let o = Options {
            count: 1,
            per_second: false,
        };
        let t = compared(&before(false), &after(false), &o);
        assert!(t.contains("more rows"), "{t}");
        assert!(!t.contains("gone.exe"), "the smallest change is cut: {t}");
    }

    #[test]
    fn volume_scoped_captures_are_flagged() {
        let events = [(0, "C:", 1, "a.exe", r"C:\a", IoKind::Read, 1)];
        let whole = export(&events, 10, false, None);
        let scoped = export(&events, 10, false, Some("C:"));
        let t = compared(&whole, &scoped, &TOTALS);
        assert!(t.contains("different volumes"), "{t}");
        assert!(!compared(&scoped, &scoped, &TOTALS).contains("different volumes"));
        assert!(row(&compared(&scoped, &scoped, &TOTALS), "Volumes", "C:").contains("0 B"));
    }

    #[test]
    fn incomplete_captures_are_noted() {
        let lossy = before(false).replace("\"lost_events\": 0", "\"lost_events\": 7");
        let t = compared(&before(false), &lossy, &TOTALS);
        assert!(t.contains("B is incomplete: 7 lost"), "{t}");
        assert!(!t.contains("A is incomplete"), "{t}");
    }

    fn error(content: &str) -> String {
        parse(content.as_bytes()).unwrap_err()
    }

    #[test]
    fn malformed_input_names_the_place() {
        assert!(error("").contains("not valid JSON"));
        assert!(error("{\"window_secs\": 1,").contains("not valid JSON"));
        assert!(error("[1]").contains("not an object"));
        assert!(error("{}").contains("`window_secs` is missing"));
        assert!(error("disk,kind,name\n").contains("CSV"));
        let good = before(true);
        for (from, to, want) in [
            ("\"window_secs\": 10", "\"window_secs\": -1", "window_secs"),
            ("\"window_secs\": 10", "\"window_secs\": 1.5", "window_secs"),
            (
                "\"window_secs\": 10",
                "\"window_secs\": \"10\"",
                "window_secs",
            ),
            (
                "\"window_secs\": 10",
                "\"window_secs\": 99999999999999999999999",
                "window_secs",
            ),
            ("\"disk\": 0", "\"disk\": 4294967296", "disks[0].disk"),
            ("\"read_bytes\"", "\"read_bytez\"", "read_bytes"),
            (
                "\"processes\": [",
                "\"processes\": 3, \"x\": [",
                "processes",
            ),
            ("\"path\": ", "\"path\": 5, \"x\": ", "files[0].path"),
            (
                "\"paths_included\": true",
                "\"paths_included\": false",
                "paths_included is false",
            ),
        ] {
            assert!(good.contains(from), "{from} not in the export:\n{good}");
            let e = error(&good.replacen(from, to, 1));
            assert!(e.contains(want), "{from} -> {to}: {e}");
        }
        // a process row is checked too (without paths there are no file rows before it)
        let e = error(&before(false).replacen("\"process\": \"", "\"process\": 5, \"x\": \"", 1));
        assert!(e.contains("processes[0].process"), "{e}");
        // errors never echo the content
        let secret = good.replacen("\"window_secs\": 10", "\"window_secs\": \"s3cret\"", 1);
        assert!(!error(&secret).contains("s3cret"));
    }

    #[test]
    fn a_disk_listed_twice_is_rejected() {
        let one = r#"{"disk":0,"volume":null,"totals":{"read_bytes":1,"write_bytes":1},"processes":[],"files":[],"volumes":[]}"#;
        let doc = |disks: &str| {
            format!(
                r#"{{"window_secs":1,"paths_included":false,"lost_events":0,"late_dropped":0,"disks":[{disks}]}}"#
            )
        };
        assert!(parse(doc(one).as_bytes()).is_ok());
        assert!(error(&doc(&format!("{one},{one}"))).contains("listed twice"));
        let long = "x".repeat(MAX_NAME + 1);
        let row = format!(
            r#""processes":[{{"process":"{long}","counters":{{"read_bytes":1,"write_bytes":1}}}}]"#
        );
        assert!(error(&doc(&one.replace(r#""processes":[]"#, &row))).contains("at most"));
        let many = vec!["0"; MAX_DISKS + 1].join(",");
        assert!(error(&doc(&many)).contains("more than"));
    }

    #[test]
    fn huge_numbers_saturate_and_differences_stay_signed() {
        let doc = |read: u64| {
            format!(
                r#"{{"window_secs":1,"paths_included":false,"lost_events":0,"late_dropped":0,"disks":[
                {{"disk":0,"volume":null,"totals":{{"read_bytes":{read},"write_bytes":0}},"files":[],"volumes":[],
                "processes":[{{"process":"a","counters":{{"read_bytes":{read},"write_bytes":0}}}},
                             {{"process":"A","counters":{{"read_bytes":{read},"write_bytes":0}}}}]}}]}}"#
            )
        };
        let a = parse(doc(u64::MAX).as_bytes()).unwrap();
        assert_eq!(a.processes.values().next().unwrap().1.read, u64::MAX);
        let t = compared(&doc(u64::MAX), &doc(0), &TOTALS);
        assert!(row(&t, "Disks", "disk 0").contains(" -"), "{t}");
    }

    #[test]
    fn depth_is_limited_without_counting_brackets_inside_strings() {
        let nest = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
        assert!(check_depth(&nest(MAX_DEPTH)).is_ok());
        assert!(check_depth(&nest(MAX_DEPTH + 1)).is_err());
        assert!(error(&nest(100_000)).contains("nested deeper"));
        let in_string = format!("[\"\\\"{}\"]", "{".repeat(100));
        assert!(check_depth(&in_string).is_ok());
        assert!(check_depth(&format!("{}{}", "[]".repeat(100), "{}")).is_ok());
    }

    #[test]
    fn encodings_are_handled() {
        let good = before(false);
        let bom = [&[0xEF, 0xBB, 0xBF][..], good.as_bytes()].concat();
        assert!(parse(&bom).is_ok());
        assert!(parse(&[0xFF, 0xFE, b'{', 0])
            .unwrap_err()
            .contains("UTF-16"));
        assert!(parse(&[b'{', 0xC0]).unwrap_err().contains("UTF-8"));
    }

    #[test]
    fn files_are_read_only_up_to_the_limit() {
        let dir = std::env::temp_dir().join(format!("diskwatch-cmp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("a.json");
        std::fs::write(&p, "12345").unwrap();
        assert_eq!(read_limited(&p, 5).unwrap(), b"12345");
        assert!(read_limited(&p, 4).unwrap_err().contains("larger than"));
        assert!(
            read_limited(&dir, 100).is_err(),
            "a folder is not a capture"
        );
        assert!(read_limited(&dir.join("missing"), 100)
            .unwrap_err()
            .contains("cannot open"));
        let e = load(&p).unwrap_err();
        assert!(e.contains("a.json"), "{e}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn names_cannot_drive_the_terminal() {
        let events = [(0, "C:", 1, "a\u{1b}]0;x\u{7}.exe", r"C:\a", IoKind::Read, 1)];
        let x = export(&events, 10, true, None);
        let t = compared(&x, &x, &TOTALS);
        assert!(!t.contains('\u{1b}') && !t.contains('\u{7}'), "{t:?}");
    }

    #[test]
    fn a_volume_name_that_is_too_long_is_rejected() {
        let rows = [("a.exe", 1, 0), ("b.exe", 1, 0)];
        let scoped = |v: &str| {
            disk_with(0, &rows).replace("\"volume\":null", &format!("\"volume\":\"{v}\""))
        };
        let inner = |v: &str| {
            disk_with(0, &[]).replace(
                "\"volumes\":[]",
                &format!(
                    "\"volumes\":[{{\"volume\":\"{v}\",\"totals\":{{\"read_bytes\":1,\"write_bytes\":1}}}}]"
                ),
            )
        };
        let longest = "v".repeat(MAX_VOLUME);
        let too_long = "v".repeat(MAX_VOLUME + 1);
        assert_eq!(MAX_VOLUME, 260);
        for (disk, place) in [
            (scoped(&too_long), "disks[0].volume"),
            (inner(&too_long), "disks[0].volumes[0].volume"),
        ] {
            let e = error(&document(1, 0, 0, &disk));
            assert!(e.contains(place) && e.contains("at most 260 bytes"), "{e}");
        }
        assert!(parse(document(1, 0, 0, &inner(&longest)).as_bytes()).is_ok());
        let c = parse(document(1, 0, 0, &scoped(&longest)).as_bytes()).unwrap();
        // the rows of one disk share its name instead of copying it
        let keys: Vec<&NameKey> = c.processes.keys().collect();
        assert_eq!(keys.len(), 2);
        let volume = |k: &NameKey| k.0 .1.clone().unwrap();
        assert!(Arc::ptr_eq(&volume(keys[0]), &volume(keys[1])));
    }

    #[test]
    fn volume_names_cannot_drive_the_terminal_or_forge_lines() {
        let disk = disk_with(0, &[("a.exe", 1, 0)]).replace(
            "\"volume\":null",
            "\"volume\":\"\\u001b]0;x\\u0007\\nforged\"",
        );
        let x = document(1, 0, 0, &disk);
        let t = compared(&x, &x, &TOTALS);
        assert!(!t.contains('\u{1b}') && !t.contains('\u{7}'), "{t:?}");
        assert!(!t.lines().any(|l| l.starts_with("FORGED")), "{t}");
        // in the disk, volume and process sections alike
        for section in ["Disks", "Volumes", "Processes"] {
            assert!(row(&t, section, "FORGED").contains("?]0;X??FORGED"), "{t}");
        }
    }

    /// A capture document with the given head values and disk entries.
    fn document(window: u64, lost: u64, late: u64, disks: &str) -> String {
        format!(
            r#"{{"window_secs":{window},"paths_included":false,"lost_events":{lost},"late_dropped":{late},"disks":[{disks}]}}"#
        )
    }

    fn disk_with(disk: usize, processes: &[(&str, u64, u64)]) -> String {
        let rows: Vec<String> = processes
            .iter()
            .map(|(n, r, w)| {
                format!(r#"{{"process":"{n}","counters":{{"read_bytes":{r},"write_bytes":{w}}}}}"#)
            })
            .collect();
        format!(
            r#"{{"disk":{disk},"volume":null,"totals":{{"read_bytes":0,"write_bytes":0}},"processes":[{}],"files":[],"volumes":[]}}"#,
            rows.join(",")
        )
    }

    #[test]
    fn the_size_limit_is_64_mib_and_lists_may_be_exactly_full() {
        assert_eq!(MAX_FILE_BYTES, 67_108_864);
        let full: Vec<String> = (0..MAX_DISKS).map(|d| disk_with(d, &[])).collect();
        assert!(parse(document(1, 0, 0, &full.join(",")).as_bytes()).is_ok());
    }

    #[test]
    fn brackets_after_a_string_are_counted_again() {
        let deep = "[".repeat(MAX_DEPTH);
        assert!(check_depth(&format!("[\"ab\",{deep}")).is_err());
        assert!(check_depth(&format!("[\"a\\\\\",{deep}")).is_err());
    }

    #[test]
    fn late_events_alone_make_a_capture_incomplete() {
        let whole = document(1, 0, 0, "");
        let late = document(1, 0, 5, "");
        let t = compared(&whole, &late, &TOTALS);
        assert!(
            t.contains("B is incomplete: 0 lost events, 5 late events dropped"),
            "{t}"
        );
        assert!(!compared(&whole, &whole, &TOTALS).contains("incomplete"));
    }

    #[test]
    fn one_empty_window_is_enough_to_refuse_rates() {
        let o = Options {
            count: 5,
            per_second: true,
        };
        let one = parse(document(1, 0, 0, "").as_bytes()).unwrap();
        let none = parse(document(0, 0, 0, "").as_bytes()).unwrap();
        assert!(render(&one, &none, &o).is_err());
        assert!(render(&none, &one, &o).is_err());
        assert!(render(&one, &one, &o).is_ok());
    }

    #[test]
    fn rows_are_ranked_by_both_changes_and_the_notes_fit_the_count() {
        let zero = document(1, 0, 0, &disk_with(0, &[]));
        let rows = [
            ("both.exe", 10, 10),
            ("read.exe", 30, 0),
            ("small.exe", 15, 0),
        ];
        let after = document(1, 0, 0, &disk_with(0, &rows));
        let t = compared(&zero, &after, &TOTALS);
        let at = |n: &str| t.find(n).unwrap_or_else(|| panic!("{n}: {t}"));
        assert!(at("read.exe") < at("both.exe"), "{t}");
        assert!(at("both.exe") < at("small.exe"), "{t}");
        // every row shown: nothing is said to be missing
        assert!(!t.contains("more rows"), "{t}");
        let exact = Options {
            count: 3,
            per_second: false,
        };
        assert!(!compared(&zero, &after, &exact).contains("more rows"));
        // only the empty sections say so
        let processes = &t[at("== Processes")..];
        assert!(!processes.contains("(no rows)"), "{t}");
        assert!(compared(&zero, &zero, &TOTALS).contains("(no rows)"));
    }
}
