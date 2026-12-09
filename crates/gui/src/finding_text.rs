//! The Findings pane in the user's language (D64). The analyser (`diskwatch_core::report`) hands
//! over the facts behind every finding as `FindingParams` (D63); the sentences are built here
//! from per-language templates, with the very same numbers as the core English text. A finding
//! without params (an old peer, a test) and a template that is missing fall back to the core
//! English `title` and `detail`.
//!
//! Privacy: only the params are used, so a finding that was limited for a copy without names
//! (`FindingParams::limited`) reads `a process` / `a file` and never carries a path.

use crate::alert_text::fill_n;
use crate::findings::disk_name;
use crate::i18n::{t, Lang, Text};
use crate::source::DiskInfo;
use diskwatch_core::pid_text;
use diskwatch_core::report::{Finding, FindingParams, SlowKind, SpikeKind};

/// Bytes per MB as the core text divides them.
const MIB: f64 = 1024.0 * 1024.0;

/// A number as the core English text prints it with `{:.1}`.
fn one(v: f64) -> String {
    format!("{v:.1}")
}

/// A number as the core English text prints it with a plain `{}`.
fn plain(v: f64) -> String {
    format!("{v}")
}

/// The template, or `None` when the language has none (an empty text).
fn template(lang: Lang, key: Text) -> Option<&'static str> {
    Some(t(lang, key)).filter(|s| !s.is_empty())
}

/// The title of `p` in `lang`; `disk` is the display name of the disk it concerns.
pub fn render_title(lang: Lang, p: &FindingParams, disk: &str) -> Option<String> {
    let who = |name: &Option<String>, none: Text| -> String {
        name.clone().unwrap_or_else(|| t(lang, none).to_string())
    };
    let (key, args): (Text, Vec<String>) = match p {
        FindingParams::HighActiveTime { .. } => (Text::FtTitleActive, vec![disk.to_string()]),
        FindingParams::HighQueue { .. } => (Text::FtTitleQueue, vec![disk.to_string()]),
        FindingParams::HighLatency { .. } => (Text::FtTitleLatency, vec![disk.to_string()]),
        FindingParams::LowFreeSpace { .. } => (Text::FtTitleSpace, vec![disk.to_string()]),
        FindingParams::ThroughputSpike { what, .. } => (
            match what {
                SpikeKind::Read => Text::FtTitleSpikeRead,
                SpikeKind::Write => Text::FtTitleSpikeWrite,
            },
            vec![disk.to_string()],
        ),
        FindingParams::DominantProcess { process, .. } => (
            Text::FtTitleDominant,
            vec![disk.to_string(), who(process, Text::FtAProcess)],
        ),
        FindingParams::SlowResponse { kind, name, .. } => (
            Text::FtTitleSlow,
            vec![
                disk.to_string(),
                who(
                    name,
                    match kind {
                        SlowKind::Process => Text::FtAProcess,
                        SlowKind::File => Text::FtAFile,
                    },
                ),
            ],
        ),
        FindingParams::DataQuality { .. } => (Text::FtTitleQuality, Vec::new()),
        FindingParams::EtwUnavailable => (Text::FtTitleEtw, Vec::new()),
    };
    let tpl = template(lang, key)?;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    Some(fill_n(tpl, &args))
}

/// The detail sentence(s) of `p` in `lang`, with the numbers of the English text.
pub fn render_detail(lang: Lang, p: &FindingParams) -> Option<String> {
    let (key, args): (Text, Vec<String>) = match p {
        FindingParams::HighActiveTime {
            percent,
            warn_percent,
            crit_percent,
        } => (
            Text::FtDetActive,
            vec![one(*percent), plain(*warn_percent), plain(*crit_percent)],
        ),
        FindingParams::HighQueue { queue, warn, crit } => (
            Text::FtDetQueue,
            vec![one(*queue), plain(*warn), plain(*crit)],
        ),
        FindingParams::HighLatency {
            ms,
            warn_ms,
            crit_ms,
        } => (
            Text::FtDetLatency,
            vec![one(*ms), plain(*warn_ms), plain(*crit_ms)],
        ),
        FindingParams::LowFreeSpace {
            free_bytes,
            total_bytes,
            percent,
            warn_percent,
            crit_percent,
        } => (
            Text::FtDetSpace,
            vec![
                free_bytes.to_string(),
                total_bytes.to_string(),
                percent.to_string(),
                warn_percent.to_string(),
                crit_percent.to_string(),
            ],
        ),
        FindingParams::ThroughputSpike {
            what,
            recent_bps,
            median_bps,
            recent_secs,
            earlier_secs,
            factor,
        } => (
            Text::FtDetSpike,
            vec![
                one(recent_bps / MIB),
                recent_secs.to_string(),
                one(median_bps / MIB),
                earlier_secs.to_string(),
                plain(*factor),
                t(
                    lang,
                    match what {
                        SpikeKind::Read => Text::FtWordRead,
                        SpikeKind::Write => Text::FtWordWrite,
                    },
                )
                .to_string(),
            ],
        ),
        FindingParams::DominantProcess {
            process,
            pid,
            share_percent,
            disk_bps,
            window_secs,
        } => (
            Text::FtDetDominant,
            vec![
                process
                    .clone()
                    .unwrap_or_else(|| t(lang, Text::FtWhoAProcess).to_string()),
                pid_text(*pid),
                share_percent.to_string(),
                one(disk_bps / MIB),
                window_secs.to_string(),
            ],
        ),
        FindingParams::SlowResponse {
            kind,
            name,
            pid,
            avg_ms,
            ops,
            threshold_ms,
        } => {
            let who = match (name, kind) {
                (Some(n), SlowKind::Process) => {
                    fill_n(template(lang, Text::FtWhoProcess)?, &[n.as_str()])
                }
                (Some(n), SlowKind::File) => {
                    fill_n(template(lang, Text::FtWhoFile)?, &[n.as_str()])
                }
                (None, SlowKind::Process) => t(lang, Text::FtWhoAProcess).to_string(),
                (None, SlowKind::File) => t(lang, Text::FtWhoAFile).to_string(),
            };
            (
                Text::FtDetSlow,
                vec![
                    who,
                    pid_text(*pid),
                    one(*avg_ms),
                    ops.to_string(),
                    plain(*threshold_ms),
                ],
            )
        }
        FindingParams::DataQuality {
            lost,
            unnamed,
            unmapped,
        } => (
            Text::FtDetQuality,
            vec![lost.to_string(), unnamed.to_string(), unmapped.to_string()],
        ),
        FindingParams::EtwUnavailable => (Text::FtDetEtw, Vec::new()),
    };
    let tpl = template(lang, key)?;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    Some(fill_n(tpl, &args))
}

/// The disk as the title names it, in the shape of the core English one (`Disk 1 (D: E:)`), so
/// the label's own colon does not run into the one that ends the disk part of the title.
fn title_disk(lang: Lang, disk: Option<u32>, disks: &[DiskInfo]) -> String {
    let Some(n) = disk else {
        return disk_name(lang, None, disks);
    };
    let label = disks
        .iter()
        .find(|d| d.disk == n)
        .map_or("", |d| d.label.as_str());
    let word = t(lang, Text::ColDisk);
    if label.is_empty() {
        format!("{word} {n}")
    } else {
        format!("{word} {n} ({label})")
    }
}

/// The title of `f` in `lang`: built from its params, else the core English title.
pub fn title(lang: Lang, f: &Finding, disks: &[DiskInfo]) -> String {
    f.params
        .as_ref()
        .and_then(|p| render_title(lang, p, &title_disk(lang, f.disk, disks)))
        .unwrap_or_else(|| f.title.clone())
}

/// The detail of `f` in `lang`: built from its params, else the core English detail.
pub fn detail(lang: Lang, f: &Finding) -> String {
    f.params
        .as_ref()
        .and_then(|p| render_detail(lang, p))
        .unwrap_or_else(|| f.detail.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use diskwatch_core::report::Severity;

    /// One of every shape the analyser can emit (a name present and hidden where there is one).
    fn every_params() -> Vec<FindingParams> {
        vec![
            FindingParams::HighActiveTime {
                percent: 93.456,
                warn_percent: 80.0,
                crit_percent: 95.0,
            },
            FindingParams::HighQueue {
                queue: 4.25,
                warn: 2.0,
                crit: 8.5,
            },
            FindingParams::HighLatency {
                ms: 41.2,
                warn_ms: 20.0,
                crit_ms: 50.0,
            },
            FindingParams::LowFreeSpace {
                free_bytes: 12_345_678_901,
                total_bytes: 500_107_862_016,
                percent: 2,
                warn_percent: 10,
                crit_percent: 5,
            },
            FindingParams::ThroughputSpike {
                what: SpikeKind::Read,
                recent_bps: 150.0 * MIB,
                median_bps: 20.5 * MIB,
                recent_secs: 5,
                earlier_secs: 40,
                factor: 3.0,
            },
            FindingParams::ThroughputSpike {
                what: SpikeKind::Write,
                recent_bps: 90.0 * MIB,
                median_bps: 10.0 * MIB,
                recent_secs: 5,
                earlier_secs: 55,
                factor: 3.0,
            },
            FindingParams::DominantProcess {
                process: Some("chrome.exe".into()),
                pid: 4100,
                share_percent: 62,
                disk_bps: 48.0 * MIB,
                window_secs: 30,
            },
            FindingParams::DominantProcess {
                process: None,
                pid: 0,
                share_percent: 62,
                disk_bps: 48.0 * MIB,
                window_secs: 30,
            },
            FindingParams::SlowResponse {
                kind: SlowKind::Process,
                name: Some("svchost.exe".into()),
                pid: 812,
                avg_ms: 77.7,
                ops: 120,
                threshold_ms: 50.0,
            },
            FindingParams::SlowResponse {
                kind: SlowKind::File,
                name: Some(r"C:\Users\me\secret\plan.docx".into()),
                pid: 4100,
                avg_ms: 12.3,
                ops: 41,
                threshold_ms: 10.0,
            },
            FindingParams::SlowResponse {
                kind: SlowKind::File,
                name: None,
                pid: 4100,
                avg_ms: 12.3,
                ops: 41,
                threshold_ms: 10.0,
            },
            FindingParams::SlowResponse {
                kind: SlowKind::Process,
                name: None,
                pid: 0,
                avg_ms: 12.3,
                ops: 41,
                threshold_ms: 10.0,
            },
            FindingParams::DataQuality {
                lost: 7,
                unnamed: 120,
                unmapped: 3,
            },
            FindingParams::EtwUnavailable,
        ]
    }

    /// Every number of a text, as written (digits with an optional fraction).
    fn numbers(text: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut cur = String::new();
        for c in text.chars().chain(std::iter::once(' ')) {
            let part_of_number =
                c.is_ascii_digit() || (c == '.' && !cur.is_empty() && !cur.contains('.'));
            if part_of_number {
                cur.push(c);
            } else {
                let n = cur.trim_end_matches('.').to_string();
                if !n.is_empty() {
                    out.push(n);
                }
                cur.clear();
            }
        }
        out
    }

    fn finding(p: FindingParams) -> Finding {
        Finding {
            severity: Severity::Warning,
            disk: Some(0),
            code: p.code(),
            title: p.title("Disk 0 (C:)"),
            detail: p.detail(),
            params: Some(p),
        }
    }

    #[test]
    fn the_english_templates_say_exactly_what_core_says() {
        for p in every_params() {
            assert_eq!(
                render_title(Lang::En, &p, "Disk 0 (C:)").as_deref(),
                Some(p.title("Disk 0 (C:)").as_str()),
                "{p:?}"
            );
            assert_eq!(
                render_detail(Lang::En, &p).as_deref(),
                Some(p.detail().as_str()),
                "{p:?}"
            );
        }
    }

    #[test]
    fn every_language_carries_the_same_numbers_as_the_english_text() {
        for p in every_params() {
            let want_detail = numbers(&p.detail());
            let want_title = numbers(&p.title("Disk 0 (C:)"));
            for lang in Lang::ALL {
                let detail = render_detail(lang, &p).expect("a detail");
                assert!(!detail.contains('{'), "{lang:?}: {detail}");
                // a language may put the numbers in another order
                let (mut got, mut want) = (numbers(&detail), want_detail.clone());
                got.sort();
                want.sort();
                assert_eq!(got, want, "{lang:?} {p:?}: {detail}");
                let title = render_title(lang, &p, "Disk 0 (C:)").expect("a title");
                assert!(!title.contains('{'), "{lang:?}: {title}");
                assert_eq!(numbers(&title), want_title, "{lang:?} {p:?}: {title}");
            }
        }
    }

    #[test]
    fn the_other_languages_are_not_the_english_text() {
        for p in every_params() {
            for lang in [Lang::Vi, Lang::Zh, Lang::Ja] {
                assert_ne!(
                    render_detail(lang, &p),
                    render_detail(Lang::En, &p),
                    "{lang:?} {p:?}"
                );
                assert_ne!(
                    render_title(lang, &p, "Disk 0"),
                    render_title(Lang::En, &p, "Disk 0"),
                    "{lang:?} {p:?}"
                );
            }
        }
    }

    #[test]
    fn a_finding_without_params_keeps_the_core_english_text_in_every_language() {
        let mut f = finding(FindingParams::EtwUnavailable);
        f.params = None;
        f.title = "Core title".into();
        f.detail = "Core detail.".into();
        for lang in Lang::ALL {
            assert_eq!(title(lang, &f, &[]), "Core title");
            assert_eq!(detail(lang, &f), "Core detail.");
        }
    }

    #[test]
    fn a_hidden_name_reads_as_a_process_or_a_file_and_a_path_never_appears() {
        let path = r"C:\Users\me\secret\plan.docx";
        let shown = FindingParams::SlowResponse {
            kind: SlowKind::File,
            name: Some(path.into()),
            pid: 1,
            avg_ms: 1.0,
            ops: 1,
            threshold_ms: 1.0,
        };
        let hidden = FindingParams::SlowResponse {
            kind: SlowKind::File,
            name: None,
            pid: 1,
            avg_ms: 1.0,
            ops: 1,
            threshold_ms: 1.0,
        };
        for lang in Lang::ALL {
            assert!(render_detail(lang, &shown).expect("detail").contains(path));
            for text in [
                render_detail(lang, &hidden).expect("detail"),
                render_title(lang, &hidden, "Disk 0").expect("title"),
            ] {
                assert!(
                    !text.contains("secret") && !text.contains('\\'),
                    "{lang:?}: {text}"
                );
            }
        }
        // the Vietnamese words for it
        assert!(render_detail(Lang::Vi, &hidden)
            .expect("detail")
            .starts_with("Một tệp"));
    }

    #[test]
    fn the_title_uses_the_localised_disk_name() {
        let f = finding(FindingParams::HighQueue {
            queue: 3.0,
            warn: 2.0,
            crit: 8.0,
        });
        let disks = [DiskInfo {
            gap: None,
            volumes: Vec::new(),
            disk: 0,
            label: "C:".into(),
            read_bps: 0.0,
            write_bps: 0.0,
            queue: 0.0,
            latency_ms: 0.0,
            active_percent: None,
            space: None,
            older: Vec::new(),
            history: Vec::new(),
        }];
        assert_eq!(
            title(Lang::Vi, &f, &disks),
            "Ổ đĩa 0 (C:): hàng đợi đĩa dài"
        );
        assert_eq!(title(Lang::Zh, &f, &disks), "磁盘 0 (C:)：磁盘队列过长");
    }

    #[test]
    fn the_vietnamese_wording_is_the_agreed_one() {
        let p = FindingParams::DominantProcess {
            process: Some("chrome.exe".into()),
            pid: 4100,
            share_percent: 62,
            disk_bps: 48.0 * MIB,
            window_secs: 30,
        };
        let d = render_detail(Lang::Vi, &p).expect("detail");
        assert!(
            d.contains("chiếm 62% lưu lượng; tổng tốc độ trung bình của ổ là 48.0 MB/s"),
            "{d}"
        );
        // the unit explanation is one shared line under the list, not in every finding
        assert!(!d.contains("không phải tổng"), "{d}");
    }

    #[test]
    fn an_unknown_pid_is_a_dash_in_every_language() {
        for lang in [Lang::En, Lang::Vi, Lang::Zh, Lang::Ja] {
            for mut p in every_params() {
                match &mut p {
                    FindingParams::DominantProcess { pid, .. }
                    | FindingParams::SlowResponse { pid, .. } => *pid = diskwatch_core::NO_PID,
                    _ => continue,
                }
                let f = finding(p);
                let text = render_detail(lang, f.params.as_ref().unwrap()).unwrap();
                assert!(!text.contains("4294967295"), "{lang:?}: {text}");
            }
        }
    }
}
