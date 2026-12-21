//! The text a person pastes to register diskwatch's MCP server in an agent (D130). Built here, from
//! the real path of the program that runs, so that the quoting and escaping are right; copied to
//! the clipboard only when a button is pressed. No file of any agent is read or written.

use serde_json::json;
use std::path::{Path, PathBuf};

/// `diskwatch.exe` next to the running window (what the installer puts side by side).
pub fn server_exe() -> PathBuf {
    crate::updater::installed_dir().join("diskwatch.exe")
}

/// The command for Claude Code (a path with spaces is quoted).
pub fn claude_code_command(exe: &Path) -> String {
    format!("claude mcp add diskwatch -- \"{}\" mcp", exe.display())
}

/// The entry for the MCP file of Claude Desktop (`claude_desktop_config.json`) and of other
/// agents that read the same shape. The JSON writer escapes the backslashes.
pub fn claude_desktop_config(exe: &Path) -> String {
    let value = json!({
        "mcpServers": {
            "diskwatch": {"command": exe.to_string_lossy(), "args": ["mcp"]}
        }
    });
    serde_json::to_string_pretty(&value).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXE: &str = r"C:\Program Files\diskwatch\diskwatch.exe";

    #[test]
    fn the_command_quotes_a_path_with_spaces() {
        assert_eq!(
            claude_code_command(Path::new(EXE)),
            r#"claude mcp add diskwatch -- "C:\Program Files\diskwatch\diskwatch.exe" mcp"#
        );
    }

    #[test]
    fn the_config_is_valid_json_with_the_path_intact() {
        let text = claude_desktop_config(Path::new(EXE));
        let v: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
        let server = &v["mcpServers"]["diskwatch"];
        assert_eq!(server["command"], EXE);
        assert_eq!(server["args"], json!(["mcp"]));
        // the privacy flags are never part of what is offered: the defaults stay
        assert!(!text.contains("--allow-full-paths"));
        assert!(!text.contains("--hide-process-names"));
        assert!(text.contains(r"C:\\Program Files"), "{text}");
    }

    #[test]
    fn the_server_is_the_sibling_of_the_window() {
        assert_eq!(server_exe().file_name().unwrap(), "diskwatch.exe");
    }
}
