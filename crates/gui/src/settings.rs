//! "Remember settings" (D59, on by default since D128): the settings file of the window.
//!
//! The window turns it on by itself unless the user turned it off (the demo never does). While
//! on, the UI choices below are saved in `settings.json` next to the alert log
//! (`%LOCALAPPDATA%\diskwatch`). Turning it off deletes the file at once and leaves an empty
//! `settings.off`, so that the next start does not turn it on again. The file holds a version
//! number and a closed whitelist of choices (enums, numbers and switches, and the update folder
//! the user typed). There is no field that could hold a process name, an alert or a filter, and
//! the writer only ever sees the typed `Saved` struct.
//!
//! At the next start the switch is on when the file is there, or (by default) when there is no
//! `settings.off`.
//! Reading is defensive: size cap, unknown fields ignored, every bad or unknown value falls back
//! to its default field by field, never a crash. Writing is atomic (temp file, then rename).
//! Everything takes the folder as an argument, so tests only ever use temp folders.

use crate::app::Preset;
use crate::column_resize::{extra_from, Extra, Hidden};
use crate::graph_zoom::Span;
use crate::i18n::Lang;
use crate::level::Level;
use crate::section_resize::SectionHeights;
use crate::units::ByteUnits;
use crate::view_opts::Direction;
use diskwatch_core::profile::ProfileChoice;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// The only file version this build writes and understands.
pub const VERSION: u64 = 1;
/// A settings file bigger than this is treated as corrupt (and not read at all).
pub const MAX_BYTES: u64 = 64 * 1024;
/// A change is written this long after it was made (and further changes within it join it).
pub const DEBOUNCE_MS: u64 = 600;
/// File name inside the diskwatch folder.
pub const FILE_NAME: &str = "settings.json";
/// An empty file: the user turned "Remember settings" off.
pub const OFF_NAME: &str = "settings.off";
/// Largest section height accepted from a file (px): anything else is ignored.
const MAX_HEIGHT: f64 = 4000.0;

/// Light / dark choice: `System`, the default, follows the Windows setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Appearance {
    #[default]
    System,
    Light,
    Dark,
}

impl Appearance {
    pub const ALL: [Appearance; 3] = [Appearance::System, Appearance::Light, Appearance::Dark];

    pub fn code(self) -> &'static str {
        match self {
            Appearance::System => "system",
            Appearance::Light => "light",
            Appearance::Dark => "dark",
        }
    }

    pub fn parse(s: &str) -> Option<Appearance> {
        Self::ALL.into_iter().find(|a| a.code() == s)
    }

    pub fn preference(self) -> eframe::egui::ThemePreference {
        match self {
            Appearance::System => eframe::egui::ThemePreference::System,
            Appearance::Light => eframe::egui::ThemePreference::Light,
            Appearance::Dark => eframe::egui::ThemePreference::Dark,
        }
    }
}

fn preset_code(p: Preset) -> &'static str {
    match p {
        Preset::Tabs => "tabs",
        Preset::SideBySide => "side",
        Preset::Monitor => "monitor",
    }
}

fn preset_parse(s: &str) -> Option<Preset> {
    [Preset::Tabs, Preset::SideBySide, Preset::Monitor]
        .into_iter()
        .find(|p| preset_code(*p) == s)
}

/// Everything that may be saved. `None` = "not in the file or not valid": keep the default.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Saved {
    pub lang: Option<Lang>,
    pub appearance: Option<Appearance>,
    /// Where the tables write byte units (D82).
    pub units: Option<ByteUnits>,
    /// What the tables count (D100); absent = the default, the physical disk.
    pub level: Option<Level>,
    /// What dragging added to the table columns (D86); absent while nothing was dragged.
    pub proc_columns: Option<Extra>,
    pub file_columns: Option<Extra>,
    /// The columns the user hid (D133); absent while none is hidden.
    pub proc_hidden: Option<Hidden>,
    pub file_hidden: Option<Hidden>,
    pub profile: Option<ProfileChoice>,
    pub window: Option<u64>,
    pub alerts_on: Option<bool>,
    pub flash: Option<bool>,
    pub log_on: Option<bool>,
    pub keep_log: Option<bool>,
    pub same_scale: Option<bool>,
    pub show_tips: Option<bool>,
    pub sizes: SectionHeights,
    pub preset: Option<Preset>,
    /// The panels' view choices (D73): the graph's time range and the two table switches.
    pub graph_span: Option<Span>,
    pub active_only: Option<bool>,
    pub cumulative: Option<bool>,
    /// Which rows the tables keep (D135): all, reads or writes.
    pub direction: Option<Direction>,
    /// "Mark busy disks" (D134) and the path bar under the heading (D136).
    pub busy_colour: Option<bool>,
    pub details_bar: Option<bool>,
    /// The folder an update looks in (D114): a path the user typed, kept only with Remember
    /// settings. Absent = the feature is off.
    pub update_folder: Option<String>,
}

/// Longest update folder kept (a Windows path is at most about 260 characters).
const MAX_FOLDER: usize = 400;

fn height_in(v: &Value, key: &str) -> Option<f32> {
    let h = v.get(key)?.as_f64()?;
    (h.is_finite() && h > 0.0 && h <= MAX_HEIGHT).then_some(h as f32)
}

fn hidden_in(v: &Value, key: &str) -> Option<Hidden> {
    Hidden::from_saved(v.get(key)?.as_u64()?)
}

fn widths_in(v: &Value, key: &str) -> Option<Extra> {
    let list = v.get(key)?.as_array()?;
    let numbers: Option<Vec<f64>> = list.iter().map(Value::as_f64).collect();
    extra_from(&numbers?)
}

impl Saved {
    /// The text of the settings file. Only the whitelisted fields exist here.
    pub fn to_json(&self) -> String {
        let mut o = serde_json::Map::new();
        o.insert("version".into(), json!(VERSION));
        let mut put = |k: &str, v: Option<Value>| {
            if let Some(v) = v {
                o.insert(k.into(), v);
            }
        };
        put("lang", self.lang.map(|l| json!(l.code())));
        put("appearance", self.appearance.map(|a| json!(a.code())));
        put("units", self.units.map(|u| json!(u.code())));
        put("level", self.level.map(|l| json!(l.code())));
        put("proc_columns", self.proc_columns.map(|e| json!(e)));
        put("file_columns", self.file_columns.map(|e| json!(e)));
        put("proc_hidden", self.proc_hidden.map(|h| json!(h.0)));
        put("file_hidden", self.file_hidden.map(|h| json!(h.0)));
        put("profile", self.profile.map(|p| json!(p.name())));
        put("window", self.window.map(|w| json!(w)));
        put("alerts_on", self.alerts_on.map(|b| json!(b)));
        put("flash", self.flash.map(|b| json!(b)));
        put("log_on", self.log_on.map(|b| json!(b)));
        put("keep_log", self.keep_log.map(|b| json!(b)));
        put("same_scale", self.same_scale.map(|b| json!(b)));
        put("show_tips", self.show_tips.map(|b| json!(b)));
        put("graph_height", self.sizes.graph.map(|h| json!(h)));
        put("procs_height", self.sizes.procs.map(|h| json!(h)));
        put("files_height", self.sizes.files.map(|h| json!(h)));
        put("layout", self.preset.map(|p| json!(preset_code(p))));
        put("graph_span", self.graph_span.map(|s| json!(s.secs())));
        put("active_only", self.active_only.map(|b| json!(b)));
        put("cumulative", self.cumulative.map(|b| json!(b)));
        put("direction", self.direction.map(|d| json!(d.code())));
        put("busy_colour", self.busy_colour.map(|b| json!(b)));
        put("details_bar", self.details_bar.map(|b| json!(b)));
        put(
            "update_folder",
            self.update_folder.as_ref().map(|f| json!(f)),
        );
        serde_json::to_string_pretty(&Value::Object(o)).unwrap_or_default()
    }

    /// Read the text of a settings file. Never fails: a text that is not a JSON object, or has
    /// another version, gives all defaults; every field is checked on its own.
    pub fn parse(bytes: &[u8]) -> Saved {
        let Ok(v) = serde_json::from_slice::<Value>(bytes) else {
            return Saved::default();
        };
        if v.get("version").and_then(Value::as_u64) != Some(VERSION) {
            return Saved::default();
        }
        let text = |k: &str| v.get(k).and_then(Value::as_str);
        let flag = |k: &str| v.get(k).and_then(Value::as_bool);
        Saved {
            lang: text("lang").and_then(Lang::parse),
            appearance: text("appearance").and_then(Appearance::parse),
            units: text("units").and_then(ByteUnits::parse),
            level: text("level").and_then(Level::parse),
            proc_columns: widths_in(&v, "proc_columns"),
            file_columns: widths_in(&v, "file_columns"),
            proc_hidden: hidden_in(&v, "proc_hidden"),
            file_hidden: hidden_in(&v, "file_hidden"),
            profile: text("profile").and_then(ProfileChoice::parse),
            window: v
                .get("window")
                .and_then(Value::as_u64)
                .filter(|w| crate::app::WINDOWS.contains(w)),
            alerts_on: flag("alerts_on"),
            flash: flag("flash"),
            log_on: flag("log_on"),
            keep_log: flag("keep_log"),
            same_scale: flag("same_scale"),
            show_tips: flag("show_tips"),
            sizes: SectionHeights {
                graph: height_in(&v, "graph_height"),
                procs: height_in(&v, "procs_height"),
                files: height_in(&v, "files_height"),
            },
            preset: text("layout").and_then(preset_parse),
            graph_span: v
                .get("graph_span")
                .and_then(Value::as_u64)
                .and_then(Span::from_secs),
            active_only: flag("active_only"),
            cumulative: flag("cumulative"),
            direction: text("direction").and_then(Direction::parse),
            busy_colour: flag("busy_colour"),
            details_bar: flag("details_bar"),
            update_folder: text("update_folder")
                .filter(|f| !f.trim().is_empty() && f.len() <= MAX_FOLDER)
                .map(str::to_string),
        }
    }
}

/// What reading the settings folder found.
#[derive(Clone, Debug, PartialEq)]
pub enum Loaded {
    /// No settings file: a first start, or the user turned "Remember settings" off (then
    /// `settings.off` is there).
    Absent,
    /// The file is there: "Remember settings" is on. Unreadable parts are already defaults.
    Present(Saved),
}

/// The level the settings file asks for (D100), read before the collector starts so that a user
/// who chose files does not get a physical trace first. The default without a file or a value.
pub fn level_at_start() -> Level {
    match Store::default_dir().map(|s| s.load()) {
        Some(Loaded::Present(saved)) => saved.level.unwrap_or_default(),
        _ => Level::default(),
    }
}

/// The folder holding `settings.json`.
#[derive(Clone, Debug)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn in_dir(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// The real folder: `%LOCALAPPDATA%\diskwatch`, the same one the alert log uses.
    pub fn default_dir() -> Option<Store> {
        diskwatch_core::alert_log::log_dir().map(Store::in_dir)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn path(&self) -> PathBuf {
        self.dir.join(FILE_NAME)
    }

    fn temp_path(&self) -> PathBuf {
        self.dir.join(format!("{FILE_NAME}.tmp"))
    }

    fn off_path(&self) -> PathBuf {
        self.dir.join(OFF_NAME)
    }

    pub fn load(&self) -> Loaded {
        let Ok(file) = std::fs::File::open(self.path()) else {
            return Loaded::Absent;
        };
        let mut bytes = Vec::new();
        // One byte over the cap tells "too big" without reading the rest of a huge file.
        let ok = file
            .take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .is_ok_and(|n| n as u64 <= MAX_BYTES);
        Loaded::Present(if ok {
            Saved::parse(&bytes)
        } else {
            Saved::default()
        })
    }

    /// Write atomically: a temp file in the same folder, then a rename over the real file.
    pub fn save(&self, s: &Saved) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        let tmp = self.temp_path();
        let result = (|| {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(s.to_json().as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, self.path())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }

    /// Delete the file (and a leftover temp file). A missing file is not an error.
    pub fn remove(&self) -> std::io::Result<()> {
        let _ = std::fs::remove_file(self.temp_path());
        match std::fs::remove_file(self.path()) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

/// The switch and its bookkeeping: writes only while on, only when something changed, and
/// not more often than every `DEBOUNCE_MS`.
#[derive(Debug, Default)]
pub struct Remember {
    store: Option<Store>,
    on: bool,
    /// What was last read or handed to a write (`None` while off, and until the first write after
    /// `on_by_default`).
    last: Option<Saved>,
    /// Since when `last` differs from the current choices (ms on the app clock).
    dirty_since: Option<u64>,
    /// The last write or delete failed.
    pub failed: bool,
}

impl Remember {
    /// No folder: the switch cannot be turned on (and nothing is ever written).
    pub fn new(store: Option<Store>) -> Self {
        Self {
            store,
            ..Self::default()
        }
    }

    pub fn is_on(&self) -> bool {
        self.on
    }

    pub fn available(&self) -> bool {
        self.store.is_some()
    }

    pub fn store(&self) -> Option<&Store> {
        self.store.as_ref()
    }

    /// Read the folder at start-up: the saved choices when the file exists, and the switch on.
    pub fn load(&mut self) -> Option<Saved> {
        match self.store.as_ref()?.load() {
            Loaded::Absent => None,
            Loaded::Present(s) => {
                self.on = true;
                self.last = Some(s.clone());
                Some(s)
            }
        }
    }

    /// Turn the switch on and write the file now.
    pub fn enable(&mut self, current: &Saved) {
        let Some(store) = &self.store else { return };
        let result = store.save(current);
        if result.is_ok() {
            let _ = std::fs::remove_file(store.off_path());
        }
        self.failed = result.is_err();
        // A failed write leaves the switch off: on must mean "the file is there".
        self.on = result.is_ok();
        self.last = self.on.then(|| current.clone());
        self.dirty_since = None;
    }

    /// Turn the switch on without a file yet, unless the user turned it off (D128). The first
    /// `tick` writes the file.
    pub fn on_by_default(&mut self) {
        if let Some(store) = &self.store {
            self.on = self.on || !store.off_path().exists();
        }
    }

    /// Turn the switch off, delete the file now and note that it is off.
    pub fn disable(&mut self) {
        if let Some(store) = &self.store {
            let removed = store.remove();
            let noted = std::fs::create_dir_all(&store.dir)
                .and_then(|()| std::fs::write(store.off_path(), b""));
            self.failed = removed.is_err() || noted.is_err();
        }
        self.on = false;
        self.last = None;
        self.dirty_since = None;
    }

    /// Call every frame: writes `current` once it has been different from the file for
    /// `DEBOUNCE_MS`. Does nothing while the switch is off.
    pub fn tick(&mut self, current: &Saved, now_ms: u64) {
        if !self.on {
            return;
        }
        if self.last.as_ref() == Some(current) {
            self.dirty_since = None;
            return;
        }
        let since = *self.dirty_since.get_or_insert(now_ms);
        if now_ms.saturating_sub(since) >= DEBOUNCE_MS {
            if let Some(store) = &self.store {
                self.failed = store.save(current).is_err();
            }
            // Also after a failure: do not retry every frame; the next change tries again.
            self.last = Some(current.clone());
            self.dirty_since = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use diskwatch_core::profile::Profile;

    /// A fresh empty folder under the system temp dir (never the real diskwatch folder).
    fn temp_dir(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("dw-settings-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn full() -> Saved {
        Saved {
            lang: Some(Lang::Zh),
            appearance: Some(Appearance::Light),
            units: Some(ByteUnits::Column),
            level: Some(Level::File),
            proc_columns: Some([0.0, 12.0, -8.5, 0.0, 40.0, 0.0, 0.0]),
            file_columns: Some([60.0, 0.0, 0.0, 0.0, 0.0, 0.0, -4.0]),
            proc_hidden: Some(Hidden(0b0100_0100)),
            file_hidden: Some(Hidden(1)),
            profile: Some(ProfileChoice::Fixed(Profile::Nvme)),
            window: Some(30),
            alerts_on: Some(false),
            flash: Some(false),
            log_on: Some(true),
            keep_log: Some(true),
            same_scale: Some(true),
            show_tips: Some(false),
            sizes: SectionHeights {
                graph: Some(120.0),
                procs: None,
                files: Some(300.5),
            },
            preset: Some(Preset::Monitor),
            graph_span: Some(Span::S300),
            active_only: Some(true),
            cumulative: Some(true),
            direction: Some(Direction::Writes),
            busy_colour: Some(true),
            details_bar: Some(false),
            update_folder: Some("D:/build/release".to_string()),
        }
    }

    #[test]
    fn round_trip_keeps_every_field() {
        let s = full();
        assert_eq!(Saved::parse(s.to_json().as_bytes()), s);
        let dir = temp_dir("roundtrip");
        let store = Store::in_dir(dir.clone());
        store.save(&s).unwrap();
        assert_eq!(store.load(), Loaded::Present(s));
        assert!(!dir.join("settings.json.tmp").exists(), "no temp file left");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_missing_file_is_absent() {
        let dir = temp_dir("absent");
        assert_eq!(Store::in_dir(dir.clone()).load(), Loaded::Absent);
        assert_eq!(
            Store::in_dir(dir.join("nope")).load(),
            Loaded::Absent,
            "a missing folder too"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_corrupt_file_gives_defaults_and_the_switch_stays_on() {
        let dir = temp_dir("corrupt");
        for bad in [
            "{not json",
            "",
            "[1,2,3]",
            "null",
            "\u{0}\u{1}\u{2}",
            "{\"version\":",
        ] {
            std::fs::write(dir.join(FILE_NAME), bad).unwrap();
            assert_eq!(
                Store::in_dir(dir.clone()).load(),
                Loaded::Present(Saved::default()),
                "{bad:?}"
            );
        }
        // binary rubbish (not UTF-8)
        std::fs::write(dir.join(FILE_NAME), [0xff, 0xfe, 0x80, 0x00]).unwrap();
        assert_eq!(
            Store::in_dir(dir.clone()).load(),
            Loaded::Present(Saved::default())
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_oversized_file_is_not_read() {
        let dir = temp_dir("big");
        // A valid file padded past the cap with a huge unknown field: must be ignored whole.
        let pad = "x".repeat(MAX_BYTES as usize + 10);
        let text = format!("{{\"version\":1,\"lang\":\"vi\",\"pad\":\"{pad}\"}}");
        std::fs::write(dir.join(FILE_NAME), &text).unwrap();
        assert_eq!(
            Store::in_dir(dir.clone()).load(),
            Loaded::Present(Saved::default())
        );
        // exactly at the cap is still read
        let fits = format!(
            "{{\"version\":1,\"lang\":\"vi\",\"pad\":\"{}\"}}",
            "x".repeat(100)
        );
        std::fs::write(dir.join(FILE_NAME), fits).unwrap();
        assert_eq!(
            Store::in_dir(dir.clone()).load(),
            Loaded::Present(Saved {
                lang: Some(Lang::Vi),
                ..Saved::default()
            })
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn unknown_fields_are_ignored_and_bad_values_fall_back_one_by_one() {
        let text = r#"{
            "version": 1,
            "lang": "ja",
            "appearance": "purple",
            "profile": "turbo",
            "window": 7,
            "alerts_on": "yes",
            "flash": false,
            "same_scale": 1,
            "graph_height": -5,
            "procs_height": 99999,
            "files_height": 250,
            "layout": "monitor",
            "graph_span": 45,
            "active_only": "true",
            "cumulative": true,
            "from_the_future": {"deep": [1, 2, {"x": null}]}
        }"#;
        let s = Saved::parse(text.as_bytes());
        assert_eq!(s.lang, Some(Lang::Ja));
        assert_eq!(s.appearance, None);
        assert_eq!(s.profile, None);
        assert_eq!(s.window, None, "7 s is not an offered window");
        assert_eq!(s.alerts_on, None);
        assert_eq!(s.flash, Some(false));
        assert_eq!(s.same_scale, None);
        assert_eq!(s.sizes.graph, None);
        assert_eq!(s.sizes.procs, None);
        assert_eq!(s.sizes.files, Some(250.0));
        assert_eq!(s.preset, Some(Preset::Monitor));
        assert_eq!(s.graph_span, None, "45 s is not an offered range");
        assert_eq!(s.active_only, None);
        assert_eq!(s.cumulative, Some(true));
    }

    #[test]
    fn another_version_gives_defaults() {
        for v in ["2", "0", "\"1\"", "null", "1.5"] {
            let text = format!("{{\"version\": {v}, \"lang\": \"vi\"}}");
            assert_eq!(Saved::parse(text.as_bytes()), Saved::default(), "{v}");
        }
        assert_eq!(
            Saved::parse(br#"{"lang":"vi"}"#),
            Saved::default(),
            "no version"
        );
    }

    #[test]
    fn deeply_nested_garbage_does_not_crash() {
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        assert_eq!(Saved::parse(deep.as_bytes()), Saved::default());
        let deep = format!(
            "{{\"version\":1,\"x\":{}{}}}",
            "[".repeat(5_000),
            "]".repeat(5_000)
        );
        let _ = Saved::parse(deep.as_bytes());
    }

    #[test]
    fn the_file_holds_only_the_whitelisted_keys() {
        let v: Value = serde_json::from_str(&full().to_json()).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "active_only",
                "alerts_on",
                "appearance",
                "busy_colour",
                "cumulative",
                "details_bar",
                "direction",
                "file_columns",
                "file_hidden",
                "files_height",
                "flash",
                "graph_height",
                "graph_span",
                "keep_log",
                "lang",
                "layout",
                "level",
                "log_on",
                "proc_columns",
                "proc_hidden",
                "profile",
                "same_scale",
                "show_tips",
                "units",
                "update_folder",
                "version",
                "window"
            ]
        );
        // and every value is a number, a switch or one of the short codes
        for (k, val) in v.as_object().unwrap() {
            match val {
                Value::Bool(_) | Value::Number(_) => {}
                Value::Array(a) => assert!(a.iter().all(Value::is_number), "{k}"),
                // the update folder is the one value that is a path (D114)
                Value::String(s) if k == "update_folder" => assert!(s.len() <= MAX_FOLDER),
                Value::String(s) => assert!(s.len() <= 8, "{k}={s}"),
                other => panic!("{k}: {other:?}"),
            }
        }
    }

    #[test]
    fn nothing_is_written_while_the_switch_is_off() {
        let dir = temp_dir("off");
        let mut r = Remember::new(Some(Store::in_dir(dir.clone())));
        assert!(r.load().is_none());
        assert!(!r.is_on());
        for i in 0..50u64 {
            let mut s = full();
            s.window = Some(if i % 2 == 0 { 5 } else { 10 });
            r.tick(&s, i * 10_000);
        }
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            0,
            "folder stays empty"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn turning_on_writes_at_once_and_off_deletes_at_once() {
        let dir = temp_dir("onoff");
        let mut r = Remember::new(Some(Store::in_dir(dir.clone())));
        r.enable(&full());
        assert!(r.is_on() && !r.failed);
        assert!(dir.join(FILE_NAME).is_file());
        assert_eq!(Store::in_dir(dir.clone()).load(), Loaded::Present(full()));
        r.disable();
        assert!(!r.is_on());
        assert!(!dir.join(FILE_NAME).exists(), "file is gone");
        assert!(dir.join(OFF_NAME).is_file(), "and it is noted");
        // off again: still nothing, and a change writes nothing
        r.tick(&Saved::default(), 1_000_000);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn changes_are_written_once_after_the_debounce_and_only_on_change() {
        let dir = temp_dir("debounce");
        let store = Store::in_dir(dir.clone());
        let mut r = Remember::new(Some(store.clone()));
        let mut s = full();
        r.enable(&s);
        let stamp = |p: &Path| std::fs::metadata(p).unwrap().modified().unwrap();
        let before = stamp(&store.path());
        // no change: never rewritten, however long it runs
        for i in 1..20 {
            r.tick(&s, i * 1_000);
        }
        assert_eq!(stamp(&store.path()), before);

        s.window = Some(60);
        r.tick(&s, 100_000);
        assert_eq!(
            store.load(),
            Loaded::Present(full()),
            "not written inside the debounce time"
        );
        s.window = Some(10);
        r.tick(&s, 100_000 + DEBOUNCE_MS / 2);
        assert_eq!(store.load(), Loaded::Present(full()));
        r.tick(&s, 100_000 + DEBOUNCE_MS);
        let mut want = full();
        want.window = Some(10);
        assert_eq!(
            store.load(),
            Loaded::Present(want.clone()),
            "the last value"
        );

        // a change that goes back before the debounce ends is never written
        s.window = Some(5);
        r.tick(&s, 200_000);
        s.window = Some(10);
        r.tick(&s, 200_000 + 10);
        r.tick(&s, 300_000);
        assert_eq!(store.load(), Loaded::Present(want));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_saved_file_is_read_back_and_the_switch_starts_on() {
        let dir = temp_dir("restart");
        Store::in_dir(dir.clone()).save(&full()).unwrap();
        let mut r = Remember::new(Some(Store::in_dir(dir.clone())));
        assert_eq!(r.load(), Some(full()));
        assert!(r.is_on(), "file exists = remembered");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn on_by_default_writes_the_file_and_off_stays_off_at_the_next_start() {
        let dir = temp_dir("default");
        let start = || {
            let mut r = Remember::new(Some(Store::in_dir(dir.clone())));
            r.load();
            r.on_by_default();
            r
        };
        let mut r = start();
        assert!(r.is_on());
        r.tick(&full(), 0);
        r.tick(&full(), DEBOUNCE_MS);
        assert_eq!(Store::in_dir(dir.clone()).load(), Loaded::Present(full()));
        r.disable();
        let mut r = start();
        assert!(!r.is_on(), "turned off by the user");
        r.tick(&full(), 0);
        r.tick(&full(), DEBOUNCE_MS);
        assert!(!dir.join(FILE_NAME).exists());
        r.enable(&full());
        assert!(!dir.join(OFF_NAME).exists());
        assert!(start().is_on());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn no_folder_means_the_switch_cannot_be_turned_on() {
        let mut none = Remember::new(None);
        none.on_by_default();
        assert!(!none.is_on());
        let mut r = Remember::new(None);
        assert!(!r.available());
        r.enable(&full());
        assert!(!r.is_on(), "nothing to write to");
        assert!(r.load().is_none());
    }

    #[test]
    fn a_failed_first_write_is_reported_and_leaves_the_switch_off() {
        let dir = temp_dir("fail");
        // the "folder" is a file, so nothing can be created in it
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, "x").unwrap();
        let mut r = Remember::new(Some(Store::in_dir(blocker)));
        r.enable(&full());
        assert!(r.failed);
        assert!(!r.is_on(), "on only when the file is really there");
        let _ = std::fs::remove_dir_all(dir);
    }
}
