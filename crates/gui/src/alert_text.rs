//! Alert texts in the language of the UI (D61). Core builds the English `title`, `detail` and
//! `suggestion` and, since D56, the facts behind them (`Alert::params`). This module phrases
//! those facts in en / vi / zh / ja. Names (process, service, file) and units (KB / MB / GB,
//! 1024-based, from `human_bytes`) stay as they are; only the sentence around them is translated.
//!
//! An alert without `params` (an old peer, a test) keeps its English texts untouched, and so
//! does a language with no template: nothing is ever dropped. When the params are present the
//! sentences do not repeat the process name: the card header and the Process line already say it.

use crate::alerts::who;
use crate::i18n::{disk_title, t, Lang, Text};
use diskwatch_core::fmt::human_bytes;
use diskwatch_core::watch::{Alert, AlertParams, SuggestionKind};

/// Fill `{0}`, `{1}`... of `template` in one pass (a `{1}` inside a value is never replaced), so
/// a language may reorder the pieces.
pub(crate) fn fill_n(template: &str, values: &[&str]) -> String {
    let mut out = String::with_capacity(template.len() + 16);
    let mut rest = template;
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let digit = tail.as_bytes().get(1).copied().filter(u8::is_ascii_digit);
        match (digit, tail.as_bytes().get(2)) {
            (Some(d), Some(b'}')) => {
                out.push_str(values.get(usize::from(d - b'0')).copied().unwrap_or(""));
                rest = &tail[3..];
            }
            _ => {
                out.push('{');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn fill1(template: &str, value: &str) -> String {
    template.replacen("{}", value, 1)
}

/// `the last 5 minutes`, as core's English phrase but in the chosen language.
pub fn window_text(lang: Lang, secs: f64) -> String {
    // The value is a small non-negative number of seconds; the cast saturates.
    let s = secs.max(0.0).round() as u64;
    if s < 60 {
        return fill1(t(lang, Text::AlWinSec), &s.to_string());
    }
    let m = s.saturating_add(30) / 60;
    if m == 1 {
        t(lang, Text::AlWinMin1).to_string()
    } else {
        fill1(t(lang, Text::AlWinMins), &m.to_string())
    }
}

fn rate(bps: f64) -> String {
    format!("{}/s", human_bytes(bps))
}

/// The file name after the last slash or backslash.
pub(crate) fn file_base(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// `svchost.exe (camsvc) keeps using Disk 0`.
pub fn title(lang: Lang, a: &Alert) -> String {
    let Some(p) = a.params() else {
        return a.title.clone();
    };
    let subject = who(a);
    match p {
        AlertParams::SustainedIo { .. } => fill_n(
            t(lang, Text::AlTitleSustained),
            &[&subject, &disk_title(lang, a.disk, "")],
        ),
        AlertParams::RepeatedRead { .. } => {
            let name = a
                .file
                .as_deref()
                .map(file_base)
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| t(lang, Text::AlAFile));
            fill_n(t(lang, Text::AlTitleRepeated), &[&subject, name])
        }
    }
}

/// What was observed, as sentences with the numbers and without the process name.
pub fn detail(lang: Lang, a: &Alert) -> String {
    let Some(p) = a.params() else {
        return a.detail.clone();
    };
    match p {
        AlertParams::SustainedIo {
            avg_bps,
            read_bps,
            write_bps,
            active_fraction,
            window_secs,
            hosted_services,
            ..
        } => {
            let s = fill_n(
                t(lang, Text::AlDetSustained),
                &[
                    &rate(*avg_bps),
                    &window_text(lang, *window_secs),
                    &rate(*read_bps),
                    &rate(*write_bps),
                    &format!("{:.0}", active_fraction * 100.0),
                ],
            );
            match hosted_services {
                Some(h) => format!("{} {s}", fill1(t(lang, Text::AlDetHosted), h)),
                None => s,
            }
        }
        AlertParams::RepeatedRead {
            read_bytes,
            window_secs,
            file_size,
            ratio,
            modified_between_reads,
            process_count,
            ..
        } => {
            let bytes = human_bytes(*read_bytes as f64);
            let window = window_text(lang, *window_secs);
            let mut s = match (file_size, ratio) {
                (Some(size), Some(r)) => fill_n(
                    t(lang, Text::AlDetRepeatedRatio),
                    &[
                        &bytes,
                        &window,
                        &format!("{r:.0}"),
                        &human_bytes(*size as f64),
                    ],
                ),
                _ => fill_n(t(lang, Text::AlDetRepeated), &[&bytes, &window]),
            };
            if let Some(n) = process_count.filter(|n| *n > 1) {
                s.push(' ');
                let text = match a.label {
                    Some(_) => Text::AlDetProcessesNamed,
                    None => Text::AlDetProcesses,
                };
                s.push_str(&fill_n(t(lang, text), &[&n.to_string()]));
            }
            if *modified_between_reads {
                s.push(' ');
                s.push_str(t(lang, Text::AlDetModified));
            }
            s
        }
    }
}

/// The kind of problem in a few words (the first line of an expanded card), `None` when the
/// alert has no params.
pub fn kind_line(lang: Lang, a: &Alert) -> Option<&'static str> {
    a.params().map(|p| match p {
        AlertParams::SustainedIo { .. } => t(lang, Text::AlKindSustained),
        AlertParams::RepeatedRead { .. } => t(lang, Text::AlKindRepeated),
    })
}

/// The one number that tells how bad it is: the average rate, or the bytes read again.
pub fn key_number(a: &Alert) -> Option<String> {
    a.params().map(|p| match p {
        AlertParams::SustainedIo { avg_bps, .. } => rate(*avg_bps),
        AlertParams::RepeatedRead { read_bytes, .. } => human_bytes(*read_bytes as f64),
    })
}

/// The key number of a card of several alerts: the rates or the bytes of its members added up.
/// `None` when a member has no params or the members are of both kinds.
pub fn group_key_number(members: &[&Alert]) -> Option<String> {
    if let [one] = members {
        return key_number(one);
    }
    let mut bytes: u64 = 0;
    for a in members {
        match a.params()? {
            AlertParams::RepeatedRead { read_bytes, .. } => {
                bytes = bytes.saturating_add(*read_bytes);
            }
            AlertParams::SustainedIo { .. } => return None,
        }
    }
    (!members.is_empty()).then(|| human_bytes(bytes as f64))
}

/// What the user can try: a sentence and, when there is one, the command (shown in monospace).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advice {
    pub text: String,
    pub command: Option<String>,
}

impl Advice {
    /// Sentence and command on one line, for a copy.
    pub fn flat(&self) -> String {
        match &self.command {
            Some(c) => format!("{} {c}", self.text),
            None => self.text.clone(),
        }
    }
}

/// The advice in the UI language. With params it comes from the suggestion kind (none for a
/// redacted alert, which never carried one); without params it is the English text of core.
pub fn advice(lang: Lang, a: &Alert) -> Option<Advice> {
    let Some(p) = a.params() else {
        return a
            .suggestion
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| Advice {
                text: s.to_string(),
                command: None,
            });
    };
    p.suggestion().map(|k| match k {
        SuggestionKind::RestartService { name } => Advice {
            text: t(lang, Text::AlSugRestart).to_string(),
            command: Some(format!("Restart-Service {name}")),
        },
        SuggestionKind::ProgramFileOther { file_name, .. } => Advice {
            text: fill_n(t(lang, Text::AlSugProgram), &[file_name]),
            command: None,
        },
        SuggestionKind::KeepsReadingSameFile { .. } => Advice {
            text: t(lang, Text::AlSugSame).to_string(),
            command: None,
        },
        SuggestionKind::CheckProcess { .. } => Advice {
            text: t(lang, Text::AlSugCheck).to_string(),
            command: None,
        },
    })
}

/// The distinct advice of a card's alerts, in member order.
pub fn group_advice(lang: Lang, members: &[&Alert]) -> Vec<Advice> {
    let mut out: Vec<Advice> = Vec::new();
    for a in members {
        if let Some(adv) = advice(lang, a) {
            if !out.contains(&adv) {
                out.push(adv);
            }
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use diskwatch_core::report::Severity;

    pub(crate) fn sustained(hosted: Option<&str>, sug: Option<SuggestionKind>) -> Alert {
        let params = AlertParams::SustainedIo {
            avg_bps: 4.5 * 1024.0 * 1024.0,
            read_bps: 1.5 * 1024.0 * 1024.0,
            write_bps: 3.0 * 1024.0 * 1024.0,
            active_fraction: 0.95,
            window_secs: 300.0,
            hosted_services: hosted.map(str::to_string),
            suggestion: sug,
        };
        let label = hosted.map(str::to_string).or(Some("camsvc".into()));
        let detail = params.english_detail("svchost.exe", label.as_deref(), 4360, None);
        let suggestion = params.english_suggestion();
        Alert {
            key: "sustained_io:1:svchost.exe:camsvc".into(),
            severity: Severity::Warning,
            code: "sustained_io",
            disk: 1,
            process: "svchost.exe".into(),
            pid: 4360,
            label,
            file: None,
            title: "svchost.exe (camsvc) keeps using Disk 1".into(),
            detail,
            suggestion,
            first_seen_ms: 0,
            last_seen_ms: 120_000,
            cache_served: None,
            params: Some(params),
            top_files: Vec::new(),
            top_files_secs: 0,
        }
    }

    pub(crate) const PATH: &str = r"C:\Program Files\Cloudflare\Cloudflare WARP\warp-svc.exe";

    pub(crate) fn repeated(ratio: bool, sug: Option<SuggestionKind>) -> Alert {
        let size = 21 * 1024 * 1024u64;
        let read = 512 * 1024 * 1024u64;
        let params = AlertParams::RepeatedRead {
            read_bytes: read,
            window_secs: 120.0,
            file_size: ratio.then_some(size),
            ratio: ratio.then(|| read as f64 / size as f64),
            modified_between_reads: false,
            process_count: None,
            suggestion: sug,
        };
        let detail = params.english_detail("camsvc.exe", None, 77, Some(PATH));
        let suggestion = params.english_suggestion();
        Alert {
            key: format!("repeated_read:2:camsvc.exe:{PATH}"),
            severity: Severity::Critical,
            code: "repeated_read",
            disk: 2,
            process: "camsvc.exe".into(),
            pid: 77,
            label: None,
            file: Some(PATH.into()),
            title: "camsvc.exe keeps re-reading warp-svc.exe".into(),
            detail,
            suggestion,
            first_seen_ms: 0,
            last_seen_ms: 120_000,
            cache_served: None,
            params: Some(params),
            top_files: Vec::new(),
            top_files_secs: 0,
        }
    }

    /// Every number (digits with an optional fraction) of a text, in order.
    fn numbers(s: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut cur = String::new();
        for c in s.chars() {
            if c.is_ascii_digit() || (c == '.' && !cur.is_empty()) {
                cur.push(c);
            } else if !cur.is_empty() {
                out.push(cur.trim_end_matches('.').to_string());
                cur.clear();
            }
        }
        if !cur.is_empty() {
            out.push(cur.trim_end_matches('.').to_string());
        }
        out
    }

    /// The English reference with the part that names the process, pid and path left out.
    fn english_numbers(a: &Alert) -> Vec<String> {
        let d = &a.detail;
        let tail = match a.file.as_deref() {
            Some(p) => d.split_once(p).map_or(d.as_str(), |(_, rest)| rest),
            None => d.as_str(),
        };
        numbers(tail)
    }

    fn alerts_of_every_kind() -> Vec<Alert> {
        vec![
            sustained(
                None,
                Some(SuggestionKind::CheckProcess {
                    image: "x.exe".into(),
                }),
            ),
            sustained(
                Some("camsvc, DPS"),
                Some(SuggestionKind::RestartService { name: "DPS".into() }),
            ),
            repeated(
                true,
                Some(SuggestionKind::ProgramFileOther {
                    file_name: "warp-svc.exe".into(),
                    reader: "camsvc.exe".into(),
                }),
            ),
            repeated(
                false,
                Some(SuggestionKind::KeepsReadingSameFile {
                    image: "camsvc.exe".into(),
                }),
            ),
        ]
    }

    #[test]
    fn the_detail_carries_the_same_numbers_as_the_english_text_in_every_language() {
        for a in alerts_of_every_kind() {
            let want = english_numbers(&a);
            assert!(!want.is_empty(), "{}", a.detail);
            for lang in Lang::ALL {
                let got = numbers(&detail(lang, &a));
                for n in &want {
                    assert!(
                        got.contains(n),
                        "{lang:?}: {n} missing from {got:?} for {}",
                        a.detail
                    );
                }
                // and nothing else sneaks in
                assert_eq!(got.len(), want.len(), "{lang:?} {got:?} vs {want:?}");
            }
        }
    }

    #[test]
    fn the_english_template_says_what_core_says() {
        let a = sustained(None, None);
        assert_eq!(detail(Lang::En, &a), a.detail);
        let r = repeated(true, None);
        let d = detail(Lang::En, &r);
        assert_eq!(
            d,
            "512.0 MB read in the last 2 minutes (about 24 times the file size of 21.0 MB)."
        );
        assert_eq!(title(Lang::En, &a), a.title);
        assert_eq!(title(Lang::En, &r), r.title);
    }

    #[test]
    fn other_languages_are_translated_and_keep_names_and_units() {
        for a in alerts_of_every_kind() {
            for lang in [Lang::Vi, Lang::Zh, Lang::Ja] {
                let (ti, de) = (title(lang, &a), detail(lang, &a));
                assert_ne!(ti, title(Lang::En, &a), "{lang:?} title");
                assert_ne!(de, detail(Lang::En, &a), "{lang:?} detail");
                assert!(ti.contains("camsvc"), "{ti}");
                for s in [&ti, &de] {
                    assert!(
                        !s.contains('{') && !s.contains('}'),
                        "placeholder left in {s}"
                    );
                }
                // units are the 1024-based KB / MB / GB in every language
                assert!(
                    de.contains("MB") && !de.contains("MiB"),
                    "{lang:?} detail has no MB: {de}"
                );
            }
        }
        let r = repeated(true, None);
        for lang in Lang::ALL {
            assert!(title(lang, &r).contains("warp-svc.exe"), "{lang:?}");
        }
        let s = sustained(None, None);
        for lang in Lang::ALL {
            // the disk number is in the title, whatever the language
            assert!(title(lang, &s).contains('1'), "{lang:?}");
            assert!(title(lang, &s).contains("svchost.exe (camsvc)"), "{lang:?}");
        }
    }

    /// A re-read alert with the notes of D97.
    fn noted(modified: bool, processes: Option<u32>) -> Alert {
        let mut a = repeated(true, None);
        if let Some(AlertParams::RepeatedRead {
            modified_between_reads,
            process_count,
            ..
        }) = a.params.as_mut()
        {
            *modified_between_reads = modified;
            *process_count = processes;
        }
        let p = a.params.clone().expect("params");
        a.detail = p.english_detail(&a.process, None, a.pid, a.file.as_deref());
        a
    }

    #[test]
    fn the_notes_of_a_repeated_read_are_said_in_every_language() {
        let plain = repeated(true, None);
        for lang in Lang::ALL {
            let base = detail(lang, &plain);
            // One process, or an unknown number, adds nothing.
            assert_eq!(detail(lang, &noted(false, Some(1))), base, "{lang:?}");
            assert_eq!(detail(lang, &noted(false, None)), base, "{lang:?}");
            let many = detail(lang, &noted(false, Some(37)));
            assert!(many.starts_with(&base) && many.contains("37"), "{many}");
            let changed = detail(lang, &noted(true, None));
            assert!(changed.starts_with(&base) && changed.len() > base.len());
            let both = detail(lang, &noted(true, Some(37)));
            assert!(both.starts_with(&many), "{both}");
            assert!(both.ends_with(&changed[base.len()..]), "{both}");
            let a = noted(true, Some(37));
            // (a language may reorder them)
            let (mut got, mut want) = (numbers(&both), english_numbers(&a));
            got.sort();
            want.sort();
            assert_eq!(got, want, "{lang:?}: {both}");
            assert!(!both.contains('{'), "{both}");
            if lang != Lang::En {
                for word in ["modified", "processes"] {
                    assert!(!both.contains(word), "{lang:?}: {both}");
                }
            }
        }
        let d = detail(Lang::En, &noted(true, Some(37)));
        assert_eq!(
            d,
            "512.0 MB read in the last 2 minutes (about 24 times the file size of 21.0 MB). At least 37 processes with this name read it in this time; the amount is for all of them together, and the PID shown is only one of them. The file was modified after the first of these reads, so they may not all be reads of the same contents."
        );
        assert!(noted(true, Some(37))
            .detail
            .ends_with(&d[d.find("At least").unwrap()..]));
        let vi = detail(Lang::Vi, &noted(true, None));
        assert!(vi.ends_with("Tệp đã bị sửa sau lần đọc đầu tiên trong số này, nên có thể không phải mọi lượt đều đọc cùng một nội dung."), "{vi}");
    }

    #[test]
    fn with_a_service_name_the_name_is_said_to_be_of_only_one_process() {
        for lang in Lang::ALL {
            let mut a = noted(false, Some(3));
            let unnamed = detail(lang, &a);
            a.label = Some("camsvc".into());
            let named = detail(lang, &a);
            assert_ne!(named, unnamed, "{lang:?}");
            let want = fill_n(t(lang, Text::AlDetProcessesNamed), &["3"]);
            assert!(named.ends_with(&want), "{lang:?}: {named}");
            // One process: the name is its own.
            let mut one = noted(false, Some(1));
            one.label = Some("camsvc".into());
            assert_eq!(detail(lang, &one), detail(lang, &noted(false, Some(1))));
        }
        let p = noted(false, Some(3)).params.expect("params");
        let core = p.english_detail("svchost.exe", Some("camsvc"), 7, Some(PATH));
        assert!(core.ends_with(&fill_n(t(Lang::En, Text::AlDetProcessesNamed), &["3"])));
    }

    #[test]
    fn the_program_file_advice_names_the_file_and_does_not_lead_with_reinstalling() {
        let a = repeated(
            true,
            Some(SuggestionKind::ProgramFileOther {
                file_name: "cargo.exe".into(),
                reader: "svchost.exe".into(),
            }),
        );
        for (lang, old) in [
            (Lang::En, "update or reinstall it"),
            (Lang::Vi, "hãy cập nhật hoặc cài đặt lại nó"),
            (Lang::Zh, "请更新或重新安装它"),
            (Lang::Ja, "更新または再インストールしてください"),
        ] {
            let text = advice(lang, &a).expect("advice").text;
            assert!(text.starts_with("cargo.exe"), "{text}");
            assert!(!text.contains(old), "{lang:?}: {text}");
            assert!(!text.contains('{'), "{text}");
        }
    }

    #[test]
    fn the_window_is_phrased_in_every_language() {
        for lang in Lang::ALL {
            assert!(window_text(lang, 45.0).contains("45"), "{lang:?}");
            assert!(window_text(lang, 300.0).contains('5'), "{lang:?}");
            assert!(!window_text(lang, 60.0).contains('{'));
        }
        assert_eq!(window_text(Lang::En, 300.0), "the last 5 minutes");
        assert_eq!(window_text(Lang::En, 60.0), "the last minute");
        assert_eq!(window_text(Lang::En, 20.0), "the last 20 seconds");
    }

    #[test]
    fn advice_is_localised_by_kind_and_the_command_stays_a_command() {
        let alerts = alerts_of_every_kind();
        for lang in Lang::ALL {
            let adv: Vec<Advice> = alerts.iter().filter_map(|a| advice(lang, a)).collect();
            assert_eq!(adv.len(), 4);
            for x in &adv {
                assert!(!x.text.is_empty() && !x.text.contains('{'), "{x:?}");
            }
            // only the restart advice has a command, and it is not translated
            assert_eq!(adv[1].command.as_deref(), Some("Restart-Service DPS"));
            assert!(adv.iter().filter(|x| x.command.is_some()).count() == 1);
            // the program file keeps its name
            assert!(adv[2].text.contains("warp-svc.exe"), "{lang:?}");
            if lang != Lang::En {
                for (x, a) in adv.iter().zip(&alerts) {
                    assert_ne!(Some(x.text.as_str()), a.suggestion.as_deref(), "{lang:?}");
                }
            }
        }
    }

    #[test]
    fn without_params_the_english_texts_of_core_are_used_in_every_language() {
        let mut a = sustained(None, None);
        a.params = None;
        a.suggestion = Some("sc stop camsvc".into());
        for lang in Lang::ALL {
            assert_eq!(title(lang, &a), a.title);
            assert_eq!(detail(lang, &a), a.detail);
            assert_eq!(
                advice(lang, &a),
                Some(Advice {
                    text: "sc stop camsvc".into(),
                    command: None
                })
            );
            assert_eq!(key_number(&a), None);
            assert_eq!(kind_line(lang, &a), None);
        }
    }

    #[test]
    fn a_redacted_alert_keeps_no_name_of_a_file_and_no_advice() {
        use diskwatch_ipc::{limit_alerts, BridgeLimits};
        let alerts = alerts_of_every_kind();
        let red = limit_alerts(&alerts, BridgeLimits::default());
        for a in &red {
            for lang in Lang::ALL {
                let all = format!(
                    "{} {} {:?}",
                    title(lang, a),
                    detail(lang, a),
                    advice(lang, a)
                );
                assert!(!all.contains("warp-svc"), "{lang:?}: {all}");
                assert!(!all.contains("Program Files"), "{lang:?}: {all}");
                assert!(advice(lang, a).is_none(), "{lang:?}");
                assert!(!all.contains("{"), "{all}");
            }
        }
        // the numbers survive (they are not names), the file size and ratio do not
        let d = detail(Lang::En, &red[2]);
        assert!(d.contains("512.0 MB"), "{d}");
        assert!(!d.contains("21.0 MB"), "{d}");
    }

    #[test]
    fn the_key_number_and_a_group_sum() {
        let s = sustained(None, None);
        assert_eq!(key_number(&s).as_deref(), Some("4.5 MB/s"));
        let r = repeated(true, None);
        assert_eq!(key_number(&r).as_deref(), Some("512.0 MB"));
        assert_eq!(group_key_number(&[&r, &r]).as_deref(), Some("1.0 GB"));
        assert_eq!(group_key_number(&[&s, &r]), None);
    }

    #[test]
    fn fill_n_reorders_and_leaves_odd_braces_alone() {
        assert_eq!(fill_n("{1} before {0}", &["a", "b"]), "b before a");
        assert_eq!(fill_n("{0} {0} {}", &["x{1}"]), "x{1} x{1} {}");
        assert_eq!(fill_n("a {", &[]), "a {");
        assert_eq!(fill_n("{9}", &["a"]), "");
    }
}
