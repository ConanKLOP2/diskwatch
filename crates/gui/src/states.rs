//! Which state the data is in, so an empty table says why it is empty instead of one "Waiting":
//! starting up, no Administrator rights, ETW failed to start, display frozen (stale), connected
//! but idle, or busy without attributable rows. Pure decisions plus the texts; the drawing is
//! in `app.rs`.

use crate::i18n::{t, Lang, Text};
use crate::source::{DiskInfo, DiskTables, EtwState};
use diskwatch::live::Link;
use diskwatch_ipc::collector::proto::Fault;

/// A shown snapshot older than this (the display is frozen) is called stale.
pub const STALE_MS: u64 = 5_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DataState {
    /// No disk is known yet.
    Starting,
    /// Not elevated: per-disk totals only.
    NoAdmin,
    /// The ETW session could not start (the error text of the collector).
    EtwFailed(String),
    /// Waiting for the elevated helper (D75).
    HelperConnecting,
    /// No (more) data from the helper.
    HelperLost(Fault),
    /// The shown data is this many seconds old (display frozen).
    Stale(u64),
    /// Connected, but this disk had no activity in the window.
    Idle,
    /// Connected and the disk is busy (or has rows).
    Active,
}

/// Pick the state. The two administrator problems come first because they are the ones the user
/// can act on; then "no disks yet", then stale, then idle or active.
pub fn data_state(etw: &EtwState, disks_known: bool, active: bool, age_ms: u64) -> DataState {
    match etw {
        EtwState::NeedsAdmin => return DataState::NoAdmin,
        EtwState::Failed(e) => return DataState::EtwFailed(e.clone()),
        EtwState::Helper(Link::Connecting) => return DataState::HelperConnecting,
        EtwState::Helper(Link::Lost(f)) => return DataState::HelperLost(*f),
        EtwState::Running | EtwState::Demo | EtwState::Helper(Link::Connected) => {}
    }
    if !disks_known {
        DataState::Starting
    } else if age_ms > STALE_MS {
        DataState::Stale(age_ms / 1000)
    } else if active {
        DataState::Active
    } else {
        DataState::Idle
    }
}

/// True when the disk moves bytes or has any process or file row in the window.
pub fn disk_active(disk: &DiskInfo, tables: Option<&DiskTables>) -> bool {
    disk.read_bps > 0.0
        || disk.write_bps > 0.0
        || tables.is_some_and(|t| !t.procs.is_empty() || !t.files.is_empty())
}

/// The state of one disk's panel.
pub fn for_disk(
    etw: &EtwState,
    disks_known: bool,
    disk: &DiskInfo,
    tables: Option<&DiskTables>,
    age_ms: u64,
) -> DataState {
    data_state(etw, disks_known, disk_active(disk, tables), age_ms)
}

/// What the text of an ETW start failure says about the cause (D61): the advice follows the
/// cause, and an unrecognised error says that the cause is unknown instead of guessing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EtwErrorKind {
    /// Access denied: Administrator rights are missing.
    NeedsAdmin,
    /// The trace session already exists, or Windows ran out of sessions or resources.
    Busy,
    /// A file, path or the event provider was not found: not a rights problem.
    Missing,
    /// Anything else.
    Unknown,
}

/// Classify the error text of the collector (Windows messages and `os error N` codes).
pub fn etw_error_kind(error: &str) -> EtwErrorKind {
    let l = error.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| l.contains(w));
    if has(&[
        "access is denied",
        "access denied",
        "(os error 5)",
        "0x80070005",
        "privilege",
        "administrator",
        "elevat",
    ]) {
        EtwErrorKind::NeedsAdmin
    } else if has(&[
        "already exists",
        "already in use",
        "(os error 183)",
        "(os error 1450)",
        "0x800700b7",
        "insufficient system resources",
        "too many",
        "quota",
        "maximum number of",
    ]) {
        EtwErrorKind::Busy
    } else if has(&[
        "cannot find",
        "can not find",
        "could not find",
        "not found",
        "no such file",
        "(os error 2)",
        "(os error 3)",
        "(os error 1168)",
        "provider",
    ]) {
        EtwErrorKind::Missing
    } else {
        EtwErrorKind::Unknown
    }
}

/// The cause and what to do about it, chosen by the kind of error.
pub fn etw_advice(lang: Lang, error: &str) -> &'static str {
    t(
        lang,
        match etw_error_kind(error) {
            EtwErrorKind::NeedsAdmin => Text::StateEtwAdvAdmin,
            EtwErrorKind::Busy => Text::StateEtwAdvBusy,
            EtwErrorKind::Missing => Text::StateEtwAdvMissing,
            EtwErrorKind::Unknown => Text::StateEtwAdvUnknown,
        },
    )
}

/// Why there is no (more) data from the helper, in words the user can act on.
pub fn helper_fault_text(fault: Fault) -> Text {
    match fault {
        Fault::LaunchCancelled => Text::HelperCancelled,
        Fault::LaunchFailed | Fault::MissingExe | Fault::BadExePath => Text::HelperNotStarted,
        Fault::DifferentAccount => Text::HelperAccount,
        Fault::Refused | Fault::NameTaken | Fault::Unverified => Text::HelperRefused,
        Fault::Version(_) => Text::HelperVersion,
        Fault::EtwFailed => Text::HelperEtw,
        Fault::TraceLost | Fault::Gone | Fault::TimedOut | Fault::BadData => Text::HelperGone,
    }
}

/// Replace the `{}` placeholders of a text, in order, in one pass (so a `{}` inside a value, a
/// file name for example, is never replaced). A placeholder without a value stays.
pub fn fill(template: &str, args: &[&str]) -> String {
    let mut parts = template.split("{}");
    let mut out = parts.next().unwrap_or("").to_string();
    for (i, rest) in parts.enumerate() {
        out.push_str(args.get(i).copied().unwrap_or("{}"));
        out.push_str(rest);
    }
    out
}

/// The heading of a process or file table. Without a source of rows (no rights, a failed or
/// missing collector) a count of 0 would read as "nothing uses the disk", so it is a dash.
/// Rows that are still shown (a helper that just went away) are counted as usual.
pub fn counted_title(lang: Lang, header: Text, count: usize, state: &DataState) -> String {
    let unknown = count == 0
        && matches!(
            state,
            DataState::NoAdmin
                | DataState::EtwFailed(_)
                | DataState::HelperConnecting
                | DataState::HelperLost(_)
        );
    if unknown {
        format!("{} (—)", t(lang, header))
    } else {
        format!("{} ({count})", t(lang, header))
    }
}

/// What an empty process or file table says. The state wins over the filter while there is no
/// data at all (the filter is not why the table is empty then).
pub fn table_empty_text(lang: Lang, state: &DataState, filter: &str, window: u64) -> String {
    let secs = window.to_string();
    match state {
        DataState::Starting => t(lang, Text::Waiting).to_string(),
        DataState::NoAdmin => t(lang, Text::StateNoAdminRows).to_string(),
        DataState::EtwFailed(_) => t(lang, Text::StateEtwFailedRows).to_string(),
        DataState::HelperConnecting => t(lang, Text::HelperRowsConnecting).to_string(),
        DataState::HelperLost(_) => t(lang, Text::HelperRowsLost).to_string(),
        _ if !filter.is_empty() => t(lang, Text::NoRows).to_string(),
        DataState::Stale(age) => fill(t(lang, Text::StateStale), &[&age.to_string()]),
        DataState::Idle => fill(t(lang, Text::StateIdle), &[&secs]),
        DataState::Active => fill(t(lang, Text::StateBusyNoRows), &[&secs]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_heading_does_not_count_rows_it_cannot_see() {
        let title = |n, s: &DataState| counted_title(Lang::En, Text::FilesHeader, n, s);
        let header = t(Lang::En, Text::FilesHeader);
        for state in [
            DataState::NoAdmin,
            DataState::EtwFailed("e".into()),
            DataState::HelperConnecting,
            DataState::HelperLost(Fault::Gone),
        ] {
            assert_eq!(title(0, &state), format!("{header} (—)"));
        }
        assert_eq!(title(0, &DataState::Idle), format!("{header} (0)"));
        assert_eq!(title(3, &DataState::Active), format!("{header} (3)"));
        let lost = DataState::HelperLost(Fault::Gone);
        assert_eq!(title(2, &lost), format!("{header} (2)"));
    }

    fn disk(read: f64, write: f64) -> DiskInfo {
        DiskInfo {
            gap: None,
            volumes: Vec::new(),
            disk: 0,
            label: String::new(),
            read_bps: read,
            write_bps: write,
            queue: 0.0,
            latency_ms: 0.0,
            active_percent: None,
            space: None,
            older: Vec::new(),
            history: Vec::new(),
        }
    }

    #[test]
    fn administrator_problems_win_over_everything() {
        let failed = EtwState::Failed("boom".into());
        assert_eq!(
            data_state(&EtwState::NeedsAdmin, false, true, 99_999),
            DataState::NoAdmin
        );
        assert_eq!(
            data_state(&failed, true, true, 0),
            DataState::EtwFailed("boom".into())
        );
    }

    #[test]
    fn running_data_is_starting_stale_idle_or_active_in_that_order() {
        let run = EtwState::Running;
        assert_eq!(data_state(&run, false, true, 99_999), DataState::Starting);
        assert_eq!(data_state(&run, true, true, 12_000), DataState::Stale(12));
        assert_eq!(data_state(&run, true, false, 0), DataState::Idle);
        assert_eq!(data_state(&run, true, true, 0), DataState::Active);
        assert_eq!(data_state(&run, true, true, STALE_MS), DataState::Active);
        assert_eq!(data_state(&EtwState::Demo, true, false, 0), DataState::Idle);
    }

    #[test]
    fn a_disk_is_active_with_bytes_or_with_rows() {
        assert!(!disk_active(&disk(0.0, 0.0), None));
        assert!(disk_active(&disk(1.0, 0.0), None));
        assert!(disk_active(&disk(0.0, 1.0), Some(&DiskTables::default())));
        assert!(!disk_active(&disk(0.0, 0.0), Some(&DiskTables::default())));
    }

    #[test]
    fn every_state_has_its_own_empty_text_in_every_language() {
        for lang in Lang::ALL {
            let texts: Vec<String> = [
                DataState::Starting,
                DataState::NoAdmin,
                DataState::EtwFailed("x".into()),
                DataState::Stale(8),
                DataState::Idle,
                DataState::Active,
            ]
            .iter()
            .map(|s| table_empty_text(lang, s, "", 30))
            .collect();
            for (i, a) in texts.iter().enumerate() {
                assert!(!a.contains("{}"), "{lang:?}: {a}");
                for b in &texts[i + 1..] {
                    assert_ne!(a, b, "{lang:?}: two states share a text");
                }
            }
        }
    }

    #[test]
    fn empty_text_names_the_window_and_the_age() {
        let idle = table_empty_text(Lang::En, &DataState::Idle, "", 30);
        assert!(idle.contains("30 seconds") && idle.contains("no disk activity"));
        let stale = table_empty_text(Lang::En, &DataState::Stale(12), "", 30);
        assert!(stale.contains("12 s ago"));
    }

    #[test]
    fn a_filter_only_explains_the_empty_table_when_there_is_data() {
        let no_rows = t(Lang::En, Text::NoRows);
        assert_eq!(
            table_empty_text(Lang::En, &DataState::Idle, "abc", 5),
            no_rows
        );
        assert_eq!(
            table_empty_text(Lang::En, &DataState::Active, "abc", 5),
            no_rows
        );
        for s in [
            DataState::Starting,
            DataState::NoAdmin,
            DataState::EtwFailed("e".into()),
        ] {
            assert_ne!(table_empty_text(Lang::En, &s, "abc", 5), no_rows);
        }
    }

    #[test]
    fn fill_replaces_placeholders_in_order() {
        assert_eq!(fill("a {} b {}", &["1", "2"]), "a 1 b 2");
        assert_eq!(fill("a {}", &[]), "a {}");
    }

    #[test]
    fn etw_errors_are_classified_so_the_advice_matches_the_cause() {
        use EtwErrorKind::*;
        for (text, kind) in [
            ("Access is denied. (os error 5)", NeedsAdmin),
            (
                "StartTrace failed: ERROR_ACCESS_DENIED 0x80070005",
                NeedsAdmin,
            ),
            ("A required privilege is not held by the client", NeedsAdmin),
            (
                "Cannot create a file when that file already exists. (os error 183)",
                Busy,
            ),
            (
                "Insufficient system resources exist to complete the API. (os error 1450)",
                Busy,
            ),
            ("Too many trace sessions are running", Busy),
            // the case that told the user to run as administrator
            (
                "The system cannot find the file specified. (os error 2)",
                Missing,
            ),
            (
                "The system cannot find the path specified. (os error 3)",
                Missing,
            ),
            ("The provider was not found", Missing),
            ("something nobody has seen before 0x8000FFFF", Unknown),
            ("", Unknown),
        ] {
            assert_eq!(etw_error_kind(text), kind, "{text}");
        }
    }

    #[test]
    fn each_kind_of_etw_error_has_its_own_advice_in_every_language() {
        let errors = [
            "Access is denied. (os error 5)",
            "already exists (os error 183)",
            "cannot find the file (os error 2)",
            "unknown 0x1",
        ];
        for lang in Lang::ALL {
            let texts: Vec<&str> = errors.iter().map(|e| etw_advice(lang, e)).collect();
            for (i, a) in texts.iter().enumerate() {
                assert!(!a.is_empty());
                for b in &texts[i + 1..] {
                    assert_ne!(a, b, "{lang:?}: two kinds share one advice");
                }
            }
            // a missing file is never answered with "run as Administrator"
            assert_ne!(
                etw_advice(lang, "cannot find the file (os error 2)"),
                t(lang, Text::StateEtwAdvAdmin)
            );
            // the unknown case says so and promises nothing
            assert_eq!(
                etw_advice(lang, "unknown 0x1"),
                t(lang, Text::StateEtwAdvUnknown)
            );
        }
        assert!(etw_advice(Lang::En, "unknown 0x1").contains("unknown"));
    }

    #[test]
    fn the_helper_states_have_their_own_data_states_and_texts() {
        let state = |link| data_state(&EtwState::Helper(link), true, true, 0);
        assert_eq!(state(Link::Connecting), DataState::HelperConnecting);
        assert_eq!(
            state(Link::Lost(Fault::TraceLost)),
            DataState::HelperLost(Fault::TraceLost)
        );
        assert_eq!(state(Link::Connected), DataState::Active);
        let rows = |s: &DataState| table_empty_text(Lang::En, s, "x", 5);
        assert_eq!(
            rows(&DataState::HelperConnecting),
            t(Lang::En, Text::HelperRowsConnecting)
        );
        assert_eq!(
            rows(&DataState::HelperLost(Fault::Gone)),
            t(Lang::En, Text::HelperRowsLost)
        );
    }

    #[test]
    fn every_fault_is_explained_as_refused_mismatched_or_gone() {
        use Fault::*;
        for (fault, text) in [
            (LaunchCancelled, Text::HelperCancelled),
            (LaunchFailed, Text::HelperNotStarted),
            (MissingExe, Text::HelperNotStarted),
            (BadExePath, Text::HelperNotStarted),
            (DifferentAccount, Text::HelperAccount),
            (Refused, Text::HelperRefused),
            (NameTaken, Text::HelperRefused),
            (Unverified, Text::HelperRefused),
            (Version(None), Text::HelperVersion),
            (Version(Some(2)), Text::HelperVersion),
            (EtwFailed, Text::HelperEtw),
            (TraceLost, Text::HelperGone),
            (Gone, Text::HelperGone),
            (TimedOut, Text::HelperGone),
            (BadData, Text::HelperGone),
        ] {
            assert_eq!(helper_fault_text(fault), text, "{fault:?}");
        }
    }

    #[test]
    fn a_placeholder_inside_a_value_is_not_replaced() {
        assert_eq!(fill("{} and {}", &["a{}b", "c"]), "a{}b and c");
        assert_eq!(fill("{} and {}", &["x"]), "x and {}");
        assert_eq!(fill("none", &["x"]), "none");
    }
}
