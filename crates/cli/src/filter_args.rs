//! The filter flags of `diskwatch top` and `diskwatch export` (D69): `--filter <expr>` in the
//! unified language of `diskwatch_core::filter`, and the older `--process` / `--path` flags,
//! converted into the same `Filter`. Parsers return the message clap prints (exit code 2).

use diskwatch_core::Filter;

/// `--filter`: the unified language. The error names the term that is wrong.
pub fn parse_filter(text: &str) -> Result<Filter, String> {
    Filter::parse(text).map_err(|e| format!("invalid filter: {e}"))
}

/// `--process <text>`: a case-insensitive substring of the process name, taken literally.
pub fn parse_process(text: &str) -> Result<Filter, String> {
    Filter::legacy(Some(text), None).map_err(|e| format!("invalid --process: {e}"))
}

/// `--path <text>`: a case-insensitive substring of the file path, taken literally.
pub fn parse_path(text: &str) -> Result<Filter, String> {
    Filter::legacy(None, Some(text)).map_err(|e| format!("invalid --path: {e}"))
}

/// The three flags together: every condition given must hold.
pub fn combine(filter: Option<Filter>, process: Option<Filter>, path: Option<Filter>) -> Filter {
    [filter, process, path]
        .into_iter()
        .flatten()
        .fold(Filter::default(), Filter::and)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_flag_errors_say_what_is_wrong() {
        let e = parse_filter("size~5").unwrap_err();
        assert!(e.starts_with("invalid filter: "), "{e}");
        assert!(e.contains("term 1") && e.contains("size"), "{e}");
        assert!(parse_filter("pid=1 pname~a").is_ok());
        assert!(parse_filter("").unwrap().is_empty());
    }

    #[test]
    fn legacy_flags_are_literal_text() {
        // `=` and spaces are not syntax here
        let f = parse_process("a=b c").unwrap();
        assert!(f.matches_process(1, "xA=B Cx"));
        assert!(!f.matches_process(1, "a=b"));
        let f = parse_path("pid=1").unwrap();
        assert!(f.matches_file(r"C:\pid=1\x", 7, "z"));
        assert!(!f.matches_file(r"C:\x", 1, "z"));
        assert!(parse_process("").unwrap().is_empty());
        assert!(parse_path("").unwrap().is_empty());
    }

    #[test]
    fn legacy_flags_over_the_limit_are_refused_with_the_flag_named() {
        let long = "a".repeat(diskwatch_core::filter::MAX_VALUE_LEN + 1);
        assert!(parse_process(&long)
            .unwrap_err()
            .starts_with("invalid --process: "));
        assert!(parse_path(&long)
            .unwrap_err()
            .starts_with("invalid --path: "));
    }

    #[test]
    fn combine_requires_every_flag_given() {
        let none = combine(None, None, None);
        assert!(none.is_empty());
        let all = combine(
            Some(parse_filter("pid=1 pid=2").unwrap()),
            Some(parse_process("a").unwrap()),
            Some(parse_path("x").unwrap()),
        );
        assert!(all.matches_file(r"C:\x", 2, "a.exe"));
        assert!(!all.matches_file(r"C:\x", 3, "a.exe"));
        assert!(!all.matches_file(r"C:\x", 2, "b.exe"));
        assert!(!all.matches_file(r"C:\y", 2, "a.exe"));
        // each one alone is enough to restrict
        assert!(!combine(None, Some(parse_process("zz").unwrap()), None).matches_process(1, "a"));
        assert!(!combine(None, None, Some(parse_path("zz").unwrap())).matches_file("a", 1, "a"));
        assert!(!combine(Some(parse_filter("zz").unwrap()), None, None).matches_process(1, "a"));
    }
}
