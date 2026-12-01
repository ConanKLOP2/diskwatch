// Shared by `crates/cli/build.rs` and `crates/gui/build.rs` via `include!` (D48).
// Emits `DW_GIT=<short sha>[-dirty]`, or `unknown` when git or `.git` is missing. It never
// fails the build: every step that can go wrong falls back to `unknown`.

use std::path::{Path, PathBuf};
use std::process::Command;

fn git_out(dir: &Path, args: &[&str]) -> Option<String> {
    let o = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .ok()?;
    if !o.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&o.stdout).trim().to_string())
}

/// `7f63581` or `7f63581-dirty`; `None` without git or outside a repository.
fn git_label(dir: &Path) -> Option<String> {
    // The workspace root (`crates/..`) must itself be a checkout: a source archive unpacked
    // inside someone else's repository would otherwise report that repository's commit.
    if !dir.join("../../.git").exists() {
        return None;
    }
    let sha = git_out(dir, &["rev-parse", "--short=7", "HEAD"])?;
    if sha.is_empty() || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    // A failing `status` counts as clean: better a sha without the flag than no sha.
    let dirty = git_out(dir, &["status", "--porcelain"]).is_some_and(|s| !s.is_empty());
    Some(if dirty { format!("{sha}-dirty") } else { sha })
}

fn emit_git_env() {
    let dir = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap_or_default());
    // Rebuild when the commit changes (HEAD, the branch ref it points to, packed refs) or the
    // crate sources change (the dirty flag).
    for rel in ["HEAD", "packed-refs"] {
        if let Some(p) = git_out(&dir, &["rev-parse", "--git-path", rel]) {
            println!("cargo:rerun-if-changed={p}");
        }
    }
    if let Some(r) = git_out(&dir, &["symbolic-ref", "-q", "HEAD"]) {
        if let Some(p) = git_out(&dir, &["rev-parse", "--git-path", &r]) {
            println!("cargo:rerun-if-changed={p}");
        }
    }
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../Cargo.toml");
    println!("cargo:rerun-if-changed=../../Cargo.lock");
    println!("cargo:rerun-if-changed=..");
    let label = git_label(&dir).unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=DW_GIT={label}");
}
