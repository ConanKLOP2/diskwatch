//! MCP (Model Context Protocol) server over stdio: lets an agent ask diskwatch what the disks
//! are doing. Local only: it reads stdin and writes stdout, never opens a socket.
//!
//! STATUS: interface skeleton, implemented by the MCP work item.

use diskwatch_core::report::Report;
use std::io::{BufRead, Write};

/// Where the server gets its data. The binary implements it with the live collectors; tests use
/// a fake.
pub trait ReportSource {
    /// A fresh report; `window_secs` is the averaging window for process/file rows.
    fn report(&self, window_secs: u64) -> Report;
    /// Short human text about the data source, e.g. "ETW running" or
    /// "not elevated: per-disk totals only".
    fn status(&self) -> String;
}

/// Handle one JSON-RPC message (one line). Returns the response line, or `None` for
/// notifications. Pure: no I/O besides `src`.
pub fn handle_message(_src: &dyn ReportSource, _line: &str) -> Option<String> {
    None // TODO(mcp work item)
}

/// Serve line-delimited JSON-RPC 2.0 until `input` ends.
pub fn serve<R: BufRead, W: Write>(
    src: &dyn ReportSource,
    input: R,
    mut output: W,
) -> std::io::Result<()> {
    for line in input.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Some(resp) = handle_message(src, &line) {
            writeln!(output, "{resp}")?;
            output.flush()?;
        }
    }
    Ok(())
}
