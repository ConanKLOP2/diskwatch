//! Runs one test of this test binary again in a process of its own: for code that needs another
//! program name, or a measurement no other test may disturb.

use std::path::Path;
use std::process::Command;

/// Set in the child only; a probe test returns at once without it.
pub const SCENARIO: &str = "DW_TEST_CHILD";

/// The command that runs only the test `name` (full path inside the crate) from `exe`.
pub fn command(exe: &Path, name: &str, scenario: &str) -> Command {
    let mut c = Command::new(exe);
    c.args(["--exact", name, "--test-threads=1", "--nocapture"])
        .env(SCENARIO, scenario);
    c
}

/// Run the test `name` in a child with `scenario`. Panics unless exactly that test ran and
/// passed.
pub fn run(name: &str, scenario: &str) {
    let exe = std::env::current_exe().expect("test binary");
    let out = command(&exe, name, scenario)
        .output()
        .expect("run the test binary");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && text.contains("1 passed"),
        "{name} [{scenario}]: {text}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
