//! One small filter language for every surface (D69): the CLI `--filter`, the GUI filter boxes,
//! the TUI filter and the MCP `filter` argument. Pure, no dependency, no regex.
//!
//! ```text
//! filter  = term { whitespace term }
//! term    = key op value | word
//! key     = "pid" | "pname" | "path"           (ASCII case-insensitive)
//! op      = "="  exact, case-insensitive       (pid supports only "=")
//!         | "~"  substring, case-insensitive
//! value   = text without whitespace, or "text with spaces" in double quotes
//! word    = plain text (substring of the process name or the path, today's behaviour);
//!           "double quoted" to include spaces or a `=` / `~`
//! ```
//!
//! Terms of different keys are ANDed; repeating a key ORs its values (`pname=a pname=b`).
//! Bare words have no key to repeat, so each one is its own condition and they are ANDed
//! (`chrome cache`: both texts must be found in the process name or the path).
//!
//! A `path` condition does not apply to a table that has no paths (a process ranking): it is
//! ignored there, exactly like the old `--path` flag. A finding (MCP `find_anomalies`) is
//! different: it has no table, so a finding without the asked field does not match.

use crate::model::known_pid;
use std::fmt;

/// Longest filter text in bytes.
pub const MAX_LEN: usize = 8192;
/// Most terms in one filter.
pub const MAX_TERMS: usize = 16;
/// Longest value (after the quotes are removed) in bytes. Room for long paths: 260 characters
/// are already up to 780 bytes in UTF-8, and long-path-aware programs go far beyond 260.
pub const MAX_VALUE_LEN: usize = 4096;
/// Characters of the user's own text echoed back in an error message.
const ECHO_CHARS: usize = 24;

/// Why a filter text was refused. `Display` gives a short English message that names the term.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterError {
    /// More than `MAX_LEN` bytes.
    TooLong { max: usize },
    /// More than `MAX_TERMS` terms.
    TooManyTerms { max: usize },
    /// A control character other than whitespace (1-based character position).
    ControlChar { position: usize },
    /// A value longer than `MAX_VALUE_LEN` bytes.
    ValueTooLong { term: usize, max: usize },
    /// A `"` without its closing `"`.
    UnterminatedQuote { term: usize },
    /// `key=` / `key~` with a key that is not pid, pname or path.
    UnknownKey { term: usize, key: String },
    /// `key=` or `key~` with nothing after it, or an empty `""`.
    EmptyValue { term: usize, key: String },
    /// `pid=` with something that is not a whole number up to `u32::MAX`.
    BadPid { term: usize, value: String },
    /// `pid~...`: a pid is matched exactly.
    PidNeedsEquals { term: usize },
}

impl fmt::Display for FilterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong { max } => write!(f, "filter is longer than {max} bytes"),
            Self::TooManyTerms { max } => write!(f, "filter has more than {max} terms"),
            Self::ControlChar { position } => {
                write!(f, "control character at position {position}")
            }
            Self::ValueTooLong { term, max } => {
                write!(f, "term {term}: value is longer than {max} bytes")
            }
            Self::UnterminatedQuote { term } => {
                write!(f, "term {term}: quote is not closed")
            }
            Self::UnknownKey { term, key } => write!(
                f,
                "term {term}: unknown key \"{key}\" (use pid, pname or path; \
quote the text to search for it as it is)"
            ),
            Self::EmptyValue { term, key } => write!(f, "term {term}: {key} has no value"),
            Self::BadPid { term, value } => write!(
                f,
                "term {term}: pid must be a whole number up to {}, not \"{value}\"",
                u32::MAX
            ),
            Self::PidNeedsEquals { term } => {
                write!(f, "term {term}: pid supports only = (exact), not ~")
            }
        }
    }
}

impl std::error::Error for FilterError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Pid,
    Pname,
    Path,
    /// A bare word: the process name or the path.
    Any,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Pattern {
    Pid(u32),
    /// Lower-cased text that must equal the lower-cased haystack.
    Exact(String),
    /// Lower-cased text that must be found in the lower-cased haystack.
    Contains(String),
}

/// OR of the patterns of one key (or one bare word).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Clause {
    field: Field,
    alts: Vec<Pattern>,
}

/// A parsed filter: the AND of its clauses. The default matches everything.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    clauses: Vec<Clause>,
}

/// The lower-cased view of one row, built once per match.
struct Row {
    pid: Option<u32>,
    name: Option<String>,
    path: Option<String>,
    /// `false` for a table without paths: `path` clauses are then skipped.
    has_paths: bool,
}

fn pattern_ok(p: &Pattern, hay: &str) -> bool {
    match p {
        Pattern::Pid(_) => false,
        Pattern::Exact(t) => hay == t,
        Pattern::Contains(t) => hay.contains(t.as_str()),
    }
}

fn text_ok(alts: &[Pattern], hay: Option<&str>) -> bool {
    hay.is_some_and(|h| alts.iter().any(|p| pattern_ok(p, h)))
}

impl Clause {
    fn matches(&self, row: &Row) -> bool {
        match self.field {
            Field::Pid => row
                .pid
                .is_some_and(|pid| self.alts.contains(&Pattern::Pid(pid))),
            Field::Pname => text_ok(&self.alts, row.name.as_deref()),
            Field::Path => !row.has_paths || text_ok(&self.alts, row.path.as_deref()),
            Field::Any => {
                text_ok(&self.alts, row.name.as_deref()) || text_ok(&self.alts, row.path.as_deref())
            }
        }
    }
}

impl Filter {
    /// Parse a filter text. An empty or blank text is the match-everything filter.
    pub fn parse(text: &str) -> Result<Filter, FilterError> {
        if text.len() > MAX_LEN {
            return Err(FilterError::TooLong { max: MAX_LEN });
        }
        if let Some(i) = text
            .chars()
            .position(|c| c.is_control() && !c.is_whitespace())
        {
            return Err(FilterError::ControlChar {
                position: i.saturating_add(1),
            });
        }
        let tokens = tokenize(text)?;
        let mut pids: Vec<Pattern> = Vec::new();
        let mut pnames: Vec<Pattern> = Vec::new();
        let mut paths: Vec<Pattern> = Vec::new();
        let mut words: Vec<Clause> = Vec::new();
        for (i, tok) in tokens.into_iter().enumerate() {
            let term = i.saturating_add(1);
            if tok.value.len() > MAX_VALUE_LEN {
                return Err(FilterError::ValueTooLong {
                    term,
                    max: MAX_VALUE_LEN,
                });
            }
            let Some((key, op)) = tok.key else {
                if tok.value.is_empty() {
                    return Err(FilterError::EmptyValue {
                        term,
                        key: "text".into(),
                    });
                }
                words.push(Clause {
                    field: Field::Any,
                    alts: vec![Pattern::Contains(tok.value.to_lowercase())],
                });
                continue;
            };
            let key_l = key.to_ascii_lowercase();
            let field = match key_l.as_str() {
                "pid" => Field::Pid,
                "pname" => Field::Pname,
                "path" => Field::Path,
                _ => {
                    return Err(FilterError::UnknownKey {
                        term,
                        key: echo(&key),
                    })
                }
            };
            if tok.value.is_empty() {
                return Err(FilterError::EmptyValue { term, key: key_l });
            }
            let pattern = match (field, op) {
                (Field::Pid, '~') => return Err(FilterError::PidNeedsEquals { term }),
                (Field::Pid, _) => {
                    let n = if tok.value.bytes().all(|b| b.is_ascii_digit()) {
                        tok.value.parse::<u32>().ok()
                    } else {
                        None
                    };
                    match n {
                        Some(n) => Pattern::Pid(n),
                        None => {
                            return Err(FilterError::BadPid {
                                term,
                                value: echo(&tok.value),
                            })
                        }
                    }
                }
                (_, '=') => Pattern::Exact(tok.value.to_lowercase()),
                _ => Pattern::Contains(tok.value.to_lowercase()),
            };
            match field {
                Field::Pid => pids.push(pattern),
                Field::Pname => pnames.push(pattern),
                _ => paths.push(pattern),
            }
        }
        let mut clauses = Vec::new();
        for (field, alts) in [
            (Field::Pid, pids),
            (Field::Pname, pnames),
            (Field::Path, paths),
        ] {
            if !alts.is_empty() {
                clauses.push(Clause { field, alts });
            }
        }
        clauses.extend(words);
        Ok(Filter { clauses })
    }

    /// The old `--process` / `--path` flags as a filter: a case-insensitive substring of the
    /// process name and of the path. Taken literally (no syntax), so the text can hold `=`,
    /// `~`, quotes or spaces; an empty text means no condition (as before). Longer than
    /// `MAX_VALUE_LEN` bytes is refused.
    pub fn legacy(process: Option<&str>, path: Option<&str>) -> Result<Filter, FilterError> {
        let mut clauses = Vec::new();
        for (field, text) in [(Field::Pname, process), (Field::Path, path)] {
            let Some(t) = text.filter(|t| !t.is_empty()) else {
                continue;
            };
            if t.len() > MAX_VALUE_LEN {
                return Err(FilterError::ValueTooLong {
                    term: 1,
                    max: MAX_VALUE_LEN,
                });
            }
            clauses.push(Clause {
                field,
                alts: vec![Pattern::Contains(t.to_lowercase())],
            });
        }
        Ok(Filter { clauses })
    }

    /// Both conditions must hold.
    pub fn and(mut self, other: Filter) -> Filter {
        self.clauses.extend(other.clauses);
        self
    }

    /// True when the filter has no condition (matches every row).
    pub fn is_empty(&self) -> bool {
        self.clauses.is_empty()
    }

    fn eval(&self, row: &Row) -> bool {
        self.clauses.iter().all(|c| c.matches(row))
    }

    /// A row of a process ranking (it has no path, so `path` terms are ignored).
    pub fn matches_process(&self, pid: u32, name: &str) -> bool {
        self.is_empty()
            || self.eval(&Row {
                pid: known_pid(pid),
                name: Some(name.to_lowercase()),
                path: None,
                has_paths: false,
            })
    }

    /// A row of a file ranking.
    pub fn matches_file(&self, path: &str, pid: u32, name: &str) -> bool {
        self.is_empty()
            || self.eval(&Row {
                pid: known_pid(pid),
                name: Some(name.to_lowercase()),
                path: Some(path.to_lowercase()),
                has_paths: true,
            })
    }

    /// A finding: every asked field must be present and match (a finding that does not name
    /// a process or a file never matches a condition on it).
    pub fn matches_finding(
        &self,
        pid: Option<u32>,
        name: Option<&str>,
        path: Option<&str>,
    ) -> bool {
        self.is_empty()
            || self.eval(&Row {
                pid: pid.and_then(known_pid),
                name: name.map(str::to_lowercase),
                path: path.map(str::to_lowercase),
                has_paths: true,
            })
    }
}

/// A text that, typed into a filter box, searches for exactly `text` as one bare word: the text
/// itself when that is safe, otherwise wrapped in quotes (a `"` inside cannot be written, so it
/// becomes a space). A text longer than `MAX_VALUE_LEN` bytes keeps only its end (the file name
/// and the nearest folders of a path), which a substring search still finds.
pub fn quote_word(text: &str) -> String {
    let t = tail(text.trim(), MAX_VALUE_LEN);
    let plain =
        !t.is_empty() && !t.chars().any(|c| c.is_whitespace() || c == '"') && !looks_like_key(t);
    if plain {
        t.to_string()
    } else {
        format!("\"{}\"", t.replace('"', " "))
    }
}

/// The longest end of `s` that has at most `max` bytes and starts on a character.
fn tail(s: &str, max: usize) -> &str {
    let mut start = s.len().saturating_sub(max);
    while !s.is_char_boundary(start) {
        start = start.saturating_add(1);
    }
    &s[start..]
}

/// `abc=...` or `abc~...`: a token the parser reads as `key op value`.
fn looks_like_key(t: &str) -> bool {
    let letters = t.chars().take_while(char::is_ascii_alphabetic).count();
    letters > 0 && t[letters..].starts_with(['=', '~'])
}

/// At most `ECHO_CHARS` characters of `s`, with an ellipsis when cut.
fn echo(s: &str) -> String {
    let mut it = s.chars();
    let head: String = it.by_ref().take(ECHO_CHARS).collect();
    if it.next().is_some() {
        format!("{head}...")
    } else {
        head
    }
}

/// One whitespace-separated token with its quotes removed.
struct Token {
    /// `Some((key, op))` for `key=value` / `key~value`.
    key: Option<(String, char)>,
    value: String,
}

/// Split into tokens. A `"` starts a quoted part that may hold spaces; the quotes are not part
/// of the text. `key` is recognised only when the token starts with ASCII letters followed by
/// `=` or `~` outside any quote.
fn tokenize(text: &str) -> Result<Vec<Token>, FilterError> {
    let mut out: Vec<Token> = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        let term = out.len().saturating_add(1);
        // Hard stop before the count can grow with the input.
        if out.len() >= MAX_TERMS {
            return Err(FilterError::TooManyTerms { max: MAX_TERMS });
        }
        let mut value = String::new();
        let mut key: Option<(String, char)> = None;
        // Still possible that the text so far is a key: only unquoted ASCII letters.
        let mut key_possible = true;
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() {
                break;
            }
            chars.next();
            if c == '"' {
                key_possible = false;
                let mut closed = false;
                for q in chars.by_ref() {
                    if q == '"' {
                        closed = true;
                        break;
                    }
                    value.push(q);
                }
                if !closed {
                    return Err(FilterError::UnterminatedQuote { term });
                }
            } else if key.is_none() && key_possible && !value.is_empty() && matches!(c, '=' | '~') {
                key = Some((std::mem::take(&mut value), c));
                key_possible = false;
            } else {
                if !c.is_ascii_alphabetic() {
                    key_possible = false;
                }
                value.push(c);
            }
        }
        out.push(Token { key, value });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(text: &str) -> Filter {
        Filter::parse(text).unwrap_or_else(|e| panic!("{text:?}: {e}"))
    }

    fn err(text: &str) -> FilterError {
        Filter::parse(text).expect_err(text)
    }

    #[test]
    fn empty_and_blank_match_everything() {
        for t in ["", " ", "\t\n  \u{3000}"] {
            let f = p(t);
            assert!(f.is_empty(), "{t:?}");
            assert!(f.matches_process(1, "a.exe"));
            assert!(f.matches_file("C:\\x", 1, "a.exe"));
            assert!(f.matches_finding(None, None, None));
        }
        assert!(Filter::default().is_empty());
    }

    #[test]
    fn grammar_table() {
        // (filter, pid, name, path, expected for a file row)
        let rows: &[(&str, u32, &str, &str, bool)] = &[
            ("pid=1234", 1234, "a.exe", "C:\\x", true),
            ("pid=1234", 1235, "a.exe", "C:\\x", false),
            ("pid=0012", 12, "a.exe", "C:\\x", true),
            ("PID=7", 7, "a.exe", "C:\\x", true),
            ("pname=chrome.exe", 1, "Chrome.EXE", "C:\\x", true),
            ("pname=chrome", 1, "chrome.exe", "C:\\x", false),
            ("pname~chrome", 1, "Google Chrome.exe", "C:\\x", true),
            ("pname~CHROME", 1, "chrome.exe", "C:\\x", true),
            ("path~cache", 1, "a.exe", "C:\\Users\\Me\\CACHE\\f", true),
            ("path~cache", 1, "cache.exe", "C:\\x", false),
            ("path=c:\\x", 1, "a.exe", "C:\\X", true),
            ("path=c:\\", 1, "a.exe", "C:\\X", false),
            // bare words: process or path
            ("chrome", 1, "chrome.exe", "C:\\x", true),
            ("cache", 1, "a.exe", "C:\\cache\\x", true),
            ("nothing", 1, "a.exe", "C:\\x", false),
            // different keys AND
            ("pname~a path~x", 1, "a.exe", "C:\\x", true),
            ("pname~a path~y", 1, "a.exe", "C:\\x", false),
            ("pname~b path~x", 1, "a.exe", "C:\\x", false),
            // the same key ORs
            ("pname=a.exe pname=b.exe", 1, "b.exe", "C:\\x", true),
            ("pname=a.exe pname=b.exe", 1, "c.exe", "C:\\x", false),
            ("pid=1 pid=2", 2, "a.exe", "C:\\x", true),
            ("pid=1 pid=2", 3, "a.exe", "C:\\x", false),
            ("path~x path~y", 1, "a.exe", "C:\\y", true),
            // OR inside a key, AND with another key
            ("pid=1 pid=2 pname~a", 2, "a.exe", "C:\\x", true),
            ("pid=1 pid=2 pname~b", 2, "a.exe", "C:\\x", false),
            // bare words AND each other and each look at both fields
            ("chrome cache", 1, "chrome.exe", "C:\\cache", true),
            ("chrome cache", 1, "chrome.exe", "C:\\x", false),
            // quotes
            (
                "\"program files\"",
                1,
                "a.exe",
                "C:\\Program Files\\x",
                true,
            ),
            ("\"program files\"", 1, "a.exe", "C:\\Program\\Files", false),
            (
                "path~\"program files\"",
                1,
                "a",
                "C:\\PROGRAM FILES\\x",
                true,
            ),
            ("\"pid=1\"", 1, "pid=1.exe", "C:\\x", true),
            ("\"pid=1\"", 1, "a.exe", "C:\\x", false),
            ("a\"b c\"", 1, "a.exe", "C:\\ab c", true),
            // values may hold = and ~
            ("path~a=b", 1, "x", "C:\\A=B", true),
            ("pname~a~b", 1, "A~B.exe", "C:\\x", true),
            // a word that is not key-like stays a word
            ("c:\\users", 1, "a", "C:\\Users\\x", true),
            ("=x", 1, "a", "C:\\=x", true),
            ("~x", 1, "a", "C:\\~x", true),
            ("1=2", 1, "1=2.exe", "C:\\x", true),
        ];
        for (text, pid, name, path, want) in rows {
            assert_eq!(
                p(text).matches_file(path, *pid, name),
                *want,
                "{text:?} on pid={pid} name={name} path={path}"
            );
        }
    }

    #[test]
    fn process_rows_ignore_path_terms_and_bare_words_use_the_name_only() {
        let f = p("path~zzz");
        assert!(f.matches_process(1, "a.exe"));
        assert!(!f.matches_file("C:\\x", 1, "a.exe"));
        let f = p("pid=1 path~zzz");
        assert!(f.matches_process(1, "a.exe"));
        assert!(!f.matches_process(2, "a.exe"));
        let f = p("cache");
        assert!(!f.matches_process(1, "a.exe"));
        assert!(f.matches_process(1, "cache.exe"));
    }

    #[test]
    fn findings_need_the_asked_fields() {
        let pidf = p("pid=5");
        assert!(pidf.matches_finding(Some(5), None, None));
        assert!(!pidf.matches_finding(Some(6), Some("a"), None));
        assert!(!pidf.matches_finding(None, Some("a"), Some("C:\\x")));
        let namef = p("pname=a.exe");
        assert!(namef.matches_finding(None, Some("A.exe"), None));
        assert!(!namef.matches_finding(Some(1), None, Some("a.exe")));
        let pathf = p("path~x");
        assert!(pathf.matches_finding(None, None, Some("C:\\X")));
        assert!(!pathf.matches_finding(Some(1), Some("x"), None));
        let word = p("x");
        assert!(word.matches_finding(None, Some("X"), None));
        assert!(word.matches_finding(None, None, Some("x")));
        assert!(!word.matches_finding(Some(1), None, None));
    }

    #[test]
    fn case_insensitivity_covers_unicode() {
        assert!(p("pname=\u{c9}COLE.exe").matches_process(1, "\u{e9}cole.EXE"));
        assert!(p("pname~\u{438}\u{43c}\u{44f}").matches_process(1, "\u{418}\u{41c}\u{42f}.exe"));
        assert!(p("path~\u{30c6}\u{30b9}\u{30c8}").matches_file(
            "C:\\\u{30c6}\u{30b9}\u{30c8}",
            1,
            "a"
        ));
        assert!(p("\u{4e2d}\u{6587}").matches_file("D:\\\u{4e2d}\u{6587}\\a", 1, "a"));
        assert!(!p("pname=\u{e9}").matches_process(1, "e"));
        // keys are ASCII only: this is a bare word, not the key PID
        assert!(p("P\u{130}D=1").matches_process(1, "p\u{130}d=1.exe"));
    }

    #[test]
    fn a_key_with_a_non_letter_prefix_is_a_plain_word() {
        // These all read as bare words, never as keys.
        for t in ["p1d=3", "pid.x=3", "c:=x", "\u{e9}=x", "x-y=z"] {
            let f = p(t);
            assert_eq!(f.clauses.len(), 1, "{t}");
            assert_eq!(f.clauses[0].field, Field::Any, "{t}");
        }
    }

    #[test]
    fn error_table() {
        assert_eq!(
            err("foo=bar"),
            FilterError::UnknownKey {
                term: 1,
                key: "foo".into()
            }
        );
        assert_eq!(
            err("pid=1 size~5"),
            FilterError::UnknownKey {
                term: 2,
                key: "size".into()
            }
        );
        assert_eq!(
            err("pid="),
            FilterError::EmptyValue {
                term: 1,
                key: "pid".into()
            }
        );
        assert_eq!(
            err("PNAME~"),
            FilterError::EmptyValue {
                term: 1,
                key: "pname".into()
            }
        );
        assert_eq!(
            err("path=\"\""),
            FilterError::EmptyValue {
                term: 1,
                key: "path".into()
            }
        );
        assert_eq!(
            err("\"\""),
            FilterError::EmptyValue {
                term: 1,
                key: "text".into()
            }
        );
        for bad in [
            "abc",
            "-1",
            "+1",
            "1.5",
            "4294967296",
            "99999999999999999999",
            "1e3",
            " ",
        ] {
            let t = format!("pid=\"{bad}\"");
            assert!(
                matches!(
                    err(&t),
                    FilterError::BadPid { term: 1, .. } | FilterError::EmptyValue { .. }
                ),
                "{t}"
            );
        }
        assert!(Filter::parse("pid=4294967295").is_ok());
        assert_eq!(err("pid~5"), FilterError::PidNeedsEquals { term: 1 });
        assert_eq!(err("a \"b"), FilterError::UnterminatedQuote { term: 2 });
        assert_eq!(
            err("path~\"b c"),
            FilterError::UnterminatedQuote { term: 1 }
        );
        assert_eq!(err("a\u{0}b"), FilterError::ControlChar { position: 2 });
        assert_eq!(err("ab\u{7f}"), FilterError::ControlChar { position: 3 });
    }

    #[test]
    fn error_messages_name_the_term() {
        let m = err("pid=1 size~5").to_string();
        assert!(m.contains("term 2") && m.contains("size"), "{m}");
        let m = err("pid=abc").to_string();
        assert!(
            m.contains("term 1") && m.contains("abc") && m.contains("4294967295"),
            "{m}"
        );
        let m = err("pid~1").to_string();
        assert!(m.contains("only =") && m.contains("term 1"), "{m}");
        assert!(err("pid=").to_string().contains("pid has no value"));
        assert!(err("\"a").to_string().contains("not closed"));
        assert!(err("a\u{1}").to_string().contains("position 2"));
        assert!(err(&"x ".repeat(MAX_TERMS + 1))
            .to_string()
            .contains(&MAX_TERMS.to_string()));
        assert!(err(&"x".repeat(MAX_LEN + 1))
            .to_string()
            .contains(&MAX_LEN.to_string()));
        let m = Filter::parse(&format!("a{}", "y".repeat(MAX_VALUE_LEN)))
            .unwrap_err()
            .to_string();
        assert!(
            m.contains("term 1") && m.contains(&MAX_VALUE_LEN.to_string()),
            "{m}"
        );
        let m = FilterError::EmptyValue {
            term: 3,
            key: "path".into(),
        }
        .to_string();
        assert_eq!(m, "term 3: path has no value");
    }

    #[test]
    fn an_echoed_fragment_is_cut() {
        let long = "k".repeat(200);
        let FilterError::UnknownKey { key, .. } = err(&format!("{long}=1")) else {
            panic!()
        };
        assert_eq!(key, format!("{}...", "k".repeat(ECHO_CHARS)));
        let FilterError::BadPid { value, .. } = err(&format!("pid={}", "9".repeat(50))) else {
            panic!()
        };
        assert_eq!(value, format!("{}...", "9".repeat(ECHO_CHARS)));
        // exactly the limit is not cut, and the cut is on a character, not a byte
        assert_eq!(
            echo(&"\u{e9}".repeat(ECHO_CHARS)),
            "\u{e9}".repeat(ECHO_CHARS)
        );
        assert!(echo(&"\u{e9}".repeat(ECHO_CHARS + 1)).ends_with("..."));
    }

    #[test]
    fn hard_limits_are_exact() {
        // length: the limit itself passes, one more byte is refused
        assert!(Filter::parse(&"a".repeat(MAX_VALUE_LEN)).is_ok());
        let ok = format!(
            "{} {}",
            "a".repeat(MAX_VALUE_LEN),
            "b".repeat(MAX_LEN - MAX_VALUE_LEN - 1)
        );
        assert_eq!(ok.len(), MAX_LEN);
        assert!(Filter::parse(&ok).is_ok());
        assert_eq!(
            err(&format!("{ok}b")),
            FilterError::TooLong { max: MAX_LEN }
        );
        // terms
        let terms = |n: usize| vec!["a"; n].join(" ");
        assert!(Filter::parse(&terms(MAX_TERMS)).is_ok());
        assert_eq!(
            err(&terms(MAX_TERMS + 1)),
            FilterError::TooManyTerms { max: MAX_TERMS }
        );
        // a value in quotes counts without its quotes
        assert!(Filter::parse(&format!("\"{}\"", "a".repeat(MAX_VALUE_LEN))).is_ok());
        assert!(matches!(
            err(&format!("\"{}\"", "a".repeat(MAX_VALUE_LEN + 1))),
            FilterError::ValueTooLong { term: 1, .. }
        ));
        assert!(matches!(
            err(&format!("path~{}", "a".repeat(MAX_VALUE_LEN + 1))),
            FilterError::ValueTooLong { term: 1, .. }
        ));
        assert!(matches!(
            err(&format!("a {}", "b".repeat(MAX_VALUE_LEN + 1))),
            FilterError::ValueTooLong { term: 2, .. }
        ));
    }

    #[test]
    fn huge_input_is_refused_before_it_is_walked() {
        let huge = "a ".repeat(5_000_000);
        assert_eq!(err(&huge), FilterError::TooLong { max: MAX_LEN });
        let huge = "x".repeat(10_000_000);
        assert_eq!(err(&huge), FilterError::TooLong { max: MAX_LEN });
        // many quotes within the limit stay cheap and are refused by the term count
        let quotes = "\"\" ".repeat(MAX_LEN / 3);
        assert!(Filter::parse(&quotes).is_err());
    }

    #[test]
    fn injection_like_text_is_only_text() {
        let texts = [
            "'; DROP TABLE x; --",
            "../../etc/passwd",
            "%s%n%x",
            "${jndi:ldap://x}",
            ".*",
            "[a-z]+",
            "(?i)chrome",
            "<script>alert(1)</script>",
            "C:\\*.mkv",
            "a|b",
            "\\\\server\\share",
            "chrome.exe && calc",
            "\u{202e}gnp.exe",
            "\u{feff}x",
        ];
        for t in texts {
            let Ok(f) = Filter::parse(t) else {
                // allowed only for the shapes that are errors by design (e.g. a quote)
                continue;
            };
            // regex characters are literal: ".*" does not match everything
            if t == ".*" {
                assert!(!f.matches_process(1, "abc"));
                assert!(f.matches_process(1, "x.*y"));
            }
            if t == "[a-z]+" {
                assert!(!f.matches_process(1, "abc"));
            }
            if t == "a|b" {
                assert!(!f.matches_process(1, "a"));
            }
        }
        // each is also usable as a quoted word and then searches exactly that text
        for t in ["a=b", "x~y", "pid=1", "\u{202e}x"] {
            let f = p(&quote_word(t));
            assert!(f.matches_process(1, &format!("zz{t}zz")), "{t}");
        }
        // a stray quote or a NUL is an error, never a panic
        assert!(Filter::parse("\"").is_err());
        assert!(Filter::parse("a\0").is_err());
    }

    #[test]
    fn a_long_path_quoted_from_a_row_still_filters_that_file() {
        // 200 CJK characters are 600 bytes, a long ASCII path is longer than 1000
        let cjk = format!("C:\\{}\\movie.mkv", "\u{4e2d}".repeat(200));
        let ascii = format!("C:\\{}\\my movie.mkv", "folder\\\\".repeat(150));
        for path in [cjk, ascii] {
            let f = p(&quote_word(&path));
            assert!(f.matches_file(&path, 1, "a.exe"), "{}", path.len());
            assert!(!f.matches_file("C:\\other.mkv", 1, "a.exe"));
            // the old --path flag takes it too
            let f = Filter::legacy(None, Some(&path)).unwrap();
            assert!(f.matches_file(&path, 1, "a.exe"));
        }
    }

    #[test]
    fn a_text_over_the_value_limit_keeps_its_end() {
        let exact = "a".repeat(MAX_VALUE_LEN);
        assert_eq!(quote_word(&exact), exact);
        let over = format!("Z{exact}");
        assert_eq!(quote_word(&over), exact);
        // the cut moves forward to a character start: 3-byte characters, 1 or 2 bytes spare
        for head in ["", "x", "xx"] {
            let long = format!("{head}{}end", "\u{4e2d}".repeat(MAX_VALUE_LEN));
            let q = quote_word(&long);
            assert!(
                q.len() <= MAX_VALUE_LEN && q.len() > MAX_VALUE_LEN - 3,
                "{}",
                q.len()
            );
            assert!(long.ends_with(&q));
            assert!(p(&q).matches_file(&long, 1, "a.exe"));
        }
        // a long text that needs quotes still parses, quotes included
        let spaced = "a b".repeat(MAX_VALUE_LEN);
        let q = quote_word(&spaced);
        assert_eq!(q.len(), MAX_VALUE_LEN + 2);
        assert!(p(&q).matches_file(&spaced, 1, "a.exe"));
    }

    #[test]
    fn tail_is_the_longest_end_that_fits() {
        assert_eq!(tail("abcdef", 3), "def");
        assert_eq!(tail("abc", 3), "abc");
        assert_eq!(tail("abc", 99), "abc");
        assert_eq!(tail("abc", 0), "");
        assert_eq!(tail("a\u{4e2d}b", 3), "b");
        assert_eq!(tail("a\u{4e2d}b", 4), "\u{4e2d}b");
    }

    #[test]
    fn quote_word_round_trips() {
        assert_eq!(quote_word("chrome.exe"), "chrome.exe");
        assert_eq!(quote_word("  chrome.exe "), "chrome.exe");
        assert_eq!(quote_word("my app.exe"), "\"my app.exe\"");
        assert_eq!(quote_word("a=b.exe"), "\"a=b.exe\"");
        assert_eq!(quote_word("a~b"), "\"a~b\"");
        assert_eq!(quote_word("say\"hi"), "\"say hi\"");
        assert_eq!(quote_word(""), "\"\"");
        // not key-like, left alone
        assert_eq!(quote_word("c:\\a=b"), "c:\\a=b");
        assert_eq!(quote_word("=a"), "=a");
        assert_eq!(quote_word("1=2"), "1=2");
        for name in [
            "chrome.exe",
            "my app.exe",
            "a=b.exe",
            "x~y",
            "pid=7",
            "A B=C",
        ] {
            let f = p(&quote_word(name));
            assert!(f.matches_process(1, name), "{name}");
            assert!(f.matches_file("C:\\x", 1, name), "{name}");
            assert!(!f.matches_process(1, "other.exe"), "{name}");
        }
    }

    #[test]
    fn legacy_flags_match_the_old_substring_behaviour() {
        fn old(hay: &str, needle: Option<&str>) -> bool {
            match needle {
                None => true,
                Some(n) => hay.to_lowercase().contains(&n.to_lowercase()),
            }
        }
        let needles = [
            None,
            Some(""),
            Some("chrome"),
            Some("CHROME"),
            Some("a b"),
            Some("pid=1"),
            Some("x~y"),
            Some("\"q\""),
            Some("\u{c9}"),
            Some("cache"),
            Some("C:\\users"),
        ];
        let procs = [
            "chrome.exe",
            "Chrome",
            "a b.exe",
            "pid=1",
            "x~y",
            "\"q\"",
            "\u{e9}",
            "z",
        ];
        let paths = [
            "C:\\Users\\Me\\Cache\\f",
            "D:\\a b",
            "\\\\srv\\x~y",
            "C:\\pid=1\\x",
            "",
            "\u{e9}.txt",
        ];
        for pn in needles {
            for pt in needles {
                let f = Filter::legacy(pn, pt).unwrap();
                for name in procs {
                    // process ranking: only the process needle applies
                    assert_eq!(f.matches_process(9, name), old(name, pn), "{pn:?} {name}");
                    for path in paths {
                        assert_eq!(
                            f.matches_file(path, 9, name),
                            old(path, pt) && old(name, pn),
                            "{pn:?} {pt:?} {path} {name}"
                        );
                    }
                }
            }
        }
        assert!(Filter::legacy(None, None).unwrap().is_empty());
        assert!(Filter::legacy(Some(""), Some("")).unwrap().is_empty());
        assert!(!Filter::legacy(Some("a"), None).unwrap().is_empty());
        assert!(!Filter::legacy(None, Some("a")).unwrap().is_empty());
    }

    #[test]
    fn legacy_refuses_a_value_over_the_limit_only() {
        let at = "a".repeat(MAX_VALUE_LEN);
        assert!(Filter::legacy(Some(&at), None).is_ok());
        assert!(Filter::legacy(None, Some(&at)).is_ok());
        let over = "a".repeat(MAX_VALUE_LEN + 1);
        assert!(matches!(
            Filter::legacy(Some(&over), None),
            Err(FilterError::ValueTooLong { .. })
        ));
        assert!(matches!(
            Filter::legacy(None, Some(&over)),
            Err(FilterError::ValueTooLong { .. })
        ));
    }

    #[test]
    fn a_single_bare_word_equals_the_old_gui_filter() {
        // The old GUI: a file matched when the path or the process contained the text, a
        // process when its name did.
        let words = ["chrome", "CACHE", "x", "\u{e9}", "a.b", "C:\\u"];
        let procs = ["chrome.exe", "a.b.exe", "\u{c9}cole", "zzz"];
        let paths = ["C:\\Users\\cache\\x", "D:\\a.b", "\u{e9}", "none"];
        for w in words {
            let f = p(w);
            for n in procs {
                assert_eq!(
                    f.matches_process(1, n),
                    n.to_lowercase().contains(&w.to_lowercase())
                );
                for pa in paths {
                    assert_eq!(
                        f.matches_file(pa, 1, n),
                        n.to_lowercase().contains(&w.to_lowercase())
                            || pa.to_lowercase().contains(&w.to_lowercase())
                    );
                }
            }
        }
    }

    #[test]
    fn and_combines_conditions() {
        let a = p("pid=1 pid=2");
        let b = p("pid=2 pid=3");
        let f = a.and(b);
        assert!(f.matches_process(2, "x"));
        assert!(!f.matches_process(1, "x"));
        assert!(!f.matches_process(3, "x"));
        let e = Filter::default().and(p("x"));
        assert!(e.matches_process(1, "x"));
        assert!(!e.matches_process(1, "y"));
    }

    // ---- property-style check against a naive oracle (deterministic) ----

    /// xorshift64*, fixed seed: the same cases on every run and machine.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        fn below(&mut self, n: usize) -> usize {
            usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
        }
        fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
            &xs[self.below(xs.len())]
        }
    }

    const ATOMS: [&str; 12] = [
        "a", "B", "chrome", "Cache", "x y", "\u{e9}", "\u{c9}", "\u{4e2d}", "1", "12", "a=b", "q",
    ];

    #[derive(Clone, Debug)]
    enum Spec {
        Pid(u32),
        Name { exact: bool, text: String },
        Path { exact: bool, text: String },
        Word(String),
    }

    fn render(specs: &[Spec]) -> String {
        specs
            .iter()
            .map(|s| match s {
                Spec::Pid(n) => format!("pid={n}"),
                Spec::Name { exact, text } => {
                    format!("pname{}\"{text}\"", if *exact { '=' } else { '~' })
                }
                Spec::Path { exact, text } => {
                    format!("path{}\"{text}\"", if *exact { '=' } else { '~' })
                }
                Spec::Word(w) => format!("\"{w}\""),
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Straight from the rules in the module doc, no shared code with the matcher.
    fn oracle(specs: &[Spec], pid: u32, name: &str, path: Option<&str>) -> bool {
        let lc = |s: &str| s.to_lowercase();
        let mut pid_any = false;
        let mut pid_ok = false;
        let mut name_any = false;
        let mut name_ok = false;
        let mut path_any = false;
        let mut path_ok = false;
        for s in specs {
            match s {
                Spec::Pid(n) => {
                    pid_any = true;
                    pid_ok |= *n == pid;
                }
                Spec::Name { exact, text } => {
                    name_any = true;
                    name_ok |= if *exact {
                        lc(name) == lc(text)
                    } else {
                        lc(name).contains(&lc(text))
                    };
                }
                Spec::Path { exact, text } => {
                    path_any = true;
                    path_ok |= match path {
                        None => false,
                        Some(p) if *exact => lc(p) == lc(text),
                        Some(p) => lc(p).contains(&lc(text)),
                    };
                }
                Spec::Word(_) => {}
            }
        }
        let words_ok = specs.iter().all(|s| match s {
            Spec::Word(w) => {
                lc(name).contains(&lc(w)) || path.is_some_and(|p| lc(p).contains(&lc(w)))
            }
            _ => true,
        });
        (!pid_any || pid_ok)
            && (!name_any || name_ok)
            // a table without paths ignores path terms
            && (!path_any || path.is_none() || path_ok)
            && words_ok
    }

    #[test]
    fn matcher_agrees_with_a_naive_oracle_on_generated_inputs() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let mut hits = 0usize;
        let mut misses = 0usize;
        for _ in 0..4000 {
            let n = rng.below(5);
            let specs: Vec<Spec> = (0..n)
                .map(|_| match rng.below(4) {
                    0 => Spec::Pid(u32::try_from(rng.below(15)).unwrap()),
                    1 => Spec::Name {
                        exact: rng.below(2) == 0,
                        text: rng.pick(&ATOMS).to_string(),
                    },
                    2 => Spec::Path {
                        exact: rng.below(2) == 0,
                        text: rng.pick(&ATOMS).to_string(),
                    },
                    _ => Spec::Word(rng.pick(&ATOMS).to_string()),
                })
                .collect();
            let text = render(&specs);
            let f = Filter::parse(&text).unwrap_or_else(|e| panic!("{text}: {e}"));
            for _ in 0..12 {
                let pid = u32::try_from(rng.below(15)).unwrap();
                let name = format!(
                    "{}{}",
                    rng.pick(&ATOMS),
                    if rng.below(3) == 0 { "" } else { ".exe" }
                );
                let path = format!("C:\\{}\\{}", rng.pick(&ATOMS), rng.pick(&ATOMS));
                let want_file = oracle(&specs, pid, &name, Some(&path));
                let want_proc = oracle(&specs, pid, &name, None);
                assert_eq!(
                    f.matches_file(&path, pid, &name),
                    want_file,
                    "{text} | {pid} {name} {path}"
                );
                assert_eq!(
                    f.matches_process(pid, &name),
                    want_proc,
                    "{text} | {pid} {name}"
                );
                if want_file {
                    hits += 1;
                } else {
                    misses += 1;
                }
            }
            // an exact name always matches itself
            let name = rng.pick(&ATOMS).to_string();
            let exact = Spec::Name {
                exact: true,
                text: name.clone(),
            };
            let f = p(&render(&[exact]));
            assert!(f.matches_process(1, &name.to_uppercase()), "{name}");
        }
        // the generator must exercise both outcomes, or the comparison proves nothing
        assert!(hits > 500 && misses > 500, "hits {hits}, misses {misses}");
    }

    #[test]
    fn random_text_never_panics_and_obeys_the_limits() {
        let mut rng = Rng(0x1234_5678_9abc_def1);
        let alphabet: Vec<char> = "ab=~\" \t\u{0}\u{3000}\u{e9}\u{130}\u{4e2d}pid pname path\\:*?."
            .chars()
            .collect();
        for _ in 0..3000 {
            let len = rng.below(120);
            let text: String = (0..len).map(|_| *rng.pick(&alphabet)).collect();
            match Filter::parse(&text) {
                Ok(f) => {
                    assert!(f.clauses.len() <= MAX_TERMS, "{text:?}");
                    // matching never panics either
                    let _ = f.matches_file("C:\\a", 1, "b");
                    let _ = f.matches_process(1, "b");
                    let _ = f.matches_finding(None, None, None);
                }
                Err(e) => assert!(!e.to_string().is_empty()),
            }
        }
    }

    #[test]
    fn an_unknown_process_has_no_pid_to_match() {
        let f = Filter::parse(&format!("pid={}", crate::model::NO_PID)).unwrap();
        let none = crate::model::NO_PID;
        assert!(!f.matches_process(none, "<unknown>"));
        assert!(!f.matches_file("c:\\a", none, "<unknown>"));
        assert!(!f.matches_finding(Some(none), Some("<unknown>"), None));
        // it is still found by name, and a real pid still matches
        assert!(Filter::parse("pname=<unknown>")
            .unwrap()
            .matches_process(none, "<unknown>"));
        assert!(Filter::parse("pid=7").unwrap().matches_process(7, "a"));
    }
}
