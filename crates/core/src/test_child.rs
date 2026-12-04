//! Runs one test of this test binary again in a process of its own, for code that reads the
//! environment or sets process-wide state (`init`): the parent stays untouched.

use std::process::Command;

/// Set in the child only; a probe test returns at once without it.
pub const SCENARIO: &str = "DW_TEST_CHILD";

/// Run the test `name` (full path inside the crate) with `scenario` and the given variables;
/// `DISKWATCH_LOG_DIR` and `LOCALAPPDATA` are never inherited. Panics unless exactly that test
/// ran and passed.
pub fn run(name: &str, scenario: &str, env: &[(&str, &str)]) {
    let out = Command::new(std::env::current_exe().expect("test binary"))
        .args(["--exact", name, "--test-threads=1"])
        .env_remove("DISKWATCH_LOG_DIR")
        .env_remove("LOCALAPPDATA")
        .env(SCENARIO, scenario)
        .envs(env.iter().copied())
        .output()
        .expect("run the test binary");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && text.contains("1 passed"),
        "{name} [{scenario}]: {text}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
