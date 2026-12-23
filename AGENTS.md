# Rules for diskwatch (Rust, Windows disk activity monitor)

Per-disk / per-volume view of which processes and files read and write. Read `docs/BRIEF.md`, `docs/DESIGN.md`, `docs/DECISIONS.md` first.
Language: chat answers and user-facing text are Vietnamese; code, comments, commit messages and these agent files are English.

## Layout
| Path | Content |
|---|---|
| `crates/core` | pure aggregation + `report` (anomaly rules, redaction) + `watch` (long-term watchdog) (no Windows dependency): events, ring buffers, per-disk/process/file counters, top-N, path-to-volume parsing |
| `crates/etw` | ETW collector (thin unsafe, M3) |
| `crates/pdh` | PDH per-disk and per-volume counters, free space, NVMe detection (M2) |
| `crates/cli` | `diskwatch` binary and library (tables, export, live collector, TUI) |
| `crates/ipc` | named-pipe bridge: the elevated app serves its data to an unprivileged `diskwatch mcp` (opt-in, ceiling enforced by the server); also the pipe of the elevated collector (`diskwatch collector`, opt-in, D75) |
| `crates/mcp` | MCP server over stdio (`diskwatch mcp`): JSON-RPC, seven read-only tools (`get_status`, `list_disks`, `disk_history`, `top_processes`, `top_files`, `find_anomalies`, `get_alerts`) and two update tools (`get_update` reads, `request_update` only asks the user; D115), three prompts (D130), privacy enforced by `core::report::redact` |
| `crates/ai` | Anthropic Messages API client: request building, preview, parsing, rate limit, key never logged |
| `crates/gui` | `diskwatch-gui` (egui): one panel per disk or drive letter (D103), tabs / side by side / monitor / own window, texts in `i18n.rs` (English default, vi, zh, ja) |

## Rules
- `cargo fmt --all` before every commit; `cargo clippy --workspace --all-targets -- -D warnings` must pass; locally `cargo test --workspace --exclude diskwatch-gui --no-fail-fast` (the GUI tests run only when the user asks, see below). CI runs `cargo fmt --all -- --check`, the same clippy, and `cargo test --workspace --no-fail-fast -- --skip ui_check`: the GUI tests are in it, only the slow `ui_check` is left to `release.yml` (D118). When one of these commands changes, change `ci.yml` and this line together.
- **No UI tests unless the user asks** (the user, 2026-12-09): do not run `cargo test -p diskwatch-gui`, `ui_check`, screenshots or GUI mutation testing on this machine on your own. CI runs the GUI tests on every PR except `ui_check`, which is slow and only runs in the release workflow (D118); if CI is red, fix it (running just the failing test locally is fine). Say in the PR that the GUI tests were left to CI. Still write the UI tests a change needs; `clippy --all-targets` compiles them.
- Untrusted numbers (event sizes, lengths, counters) use `checked_*` / `saturating_*` / `try_from`, never a bare `+ - *` or `as`.
- Every `unsafe` block has a `// SAFETY:` comment; keep `unsafe` small and at the Windows boundary: `etw`, `pdh`, `ipc` (pipes and their security) and the few Win32 calls of `cli` and `gui`. `core`, `mcp` and `ai` have none.
- Every new behaviour is an option the user chooses; defaults keep the safe behaviour.
- File names reveal what the user does: keep data in memory, write nothing to disk unless asked (sole exceptions: the default-on alert log, D34, which records no file names unless `--log-paths`, the error log, D35, the GUI `settings.json` of D59 with UI choices and the update folder, on by default since D128 (the user's choice; turning it off leaves an empty `settings.off`), and the opt-in, off-by-default "Keep log" of findings, D79, which writes redacted findings without file names to `findings.jsonl`), never use the network. The one exception is the AI analysis of `crates/ai` (D28): an https request to the Anthropic API that the user starts each time with a consent checkbox and a key, after seeing the exact redacted report that will be sent (`docs/SECURITY.md`). Nothing else calls out: no update check, no telemetry. Local IPC only (named pipe), never a TCP port.
- Never leave an ETW trace session alive: stop and delete it on exit, clean stale sessions at start.
- Record decisions in `docs/DECISIONS.md`: one bullet per decision, `- D<number>: ...`, newest last, the next free number when you write it. Two branches can take the same number (D93, D117 and D118 each did): before merging, merge `master` in and check that `grep -o "^- D[0-9]*" docs/DECISIONS.md | sort | uniq -d` prints nothing; if it does, renumber yours to the next free number, and its references in code comments, docs and the PR text.
- Tests must fail when the guarded code is broken; no fixed-sleep asserts. Tests never touch real machine state.
- One branch and one PR per group of changes (no stacked PRs, no work on `master` directly). The repo is public: https://github.com/ConanKLOP2/diskwatch. Never push secrets, personal data or real file paths from the user's machine.
- **Always auto-merge, never ask** (the user, 2026-11-28; the ruleset `master-needs-green-ci` added 2026-12-09): for every PR the lead session opens, including docs-only ones, do not end a turn with "merge now?" and do not wait for the user to say "check CI, merge". Right after the PR is open, queue the merge at once: `gh pr merge N --merge --auto --match-head-commit <sha>`. GitHub then merges it by itself when the required check `check` is green on that exact head (the ruleset requires it; admins may bypass it, so never use the bypass: no `--admin`). A new push to the PR changes the head, so queue it again after each fix. Report the PR and that the merge is queued; check afterwards that it merged. Stop only for a red check you cannot fix, a conflict, or a permission denial. Do not change repository or branch-protection settings or the ruleset without asking.
- **Always auto-fix** (the user, 2026-11-28): when CI is red, a review comment asks for a change, or the branch conflicts with `master`, fix it on the same branch (merge `master` in, never force-push), push, and wait for green again without asking. Fix the root cause, never skip or weaken a test or lint to get green. Ask only if the fix needs a design decision or touches something outside the PR's scope.
- **Auto-merge and auto-fix are standing, explicit authorization** (the user, repeated 2026-11-30: "auto merge auto fix"): running `gh pr merge N --merge --auto --match-head-commit <sha>` right after the PR is open (GitHub merges when `check` is green), and pushing fixes to the PR branch, is pre-approved for every PR of this repo; do not ask again, in this or any later session. If a tool permission prompt still denies the merge, stop and tell the user the exact command, do not work around it.
- Commit messages: English, a short imperative subject, ending with the session attribution line; put a multi-line message in a file and use `git commit -F <file>` (shell quoting mangles it otherwise). Stage the task's files by name, not `git add -A` or `git add .`. PR body in Vietnamese with **Đã kiểm chứng** and **Chưa kiểm chứng**.
- **UI/E2E checks must never use the real mouse, keyboard, foreground window or screen** (the user, 2026-12-01): no `SetCursorPos`, `mouse_event`, `SendKeys`, `SendInput`, `SetForegroundWindow`, `MoveWindow`, no screen or window capture of a visible window, no computer-use or browser tools, no `diskwatch-gui --demo` window. Check the GUI headless with `cargo test` (see below).
- Privacy model and threat model: `docs/SECURITY.md`. Anything that can leave the machine goes through `core::report::redact` / `limit_alerts`; never send raw reports.
- Parallel work: agents work in git worktrees, one crate each, never staging `Cargo.lock`; the lead merges and reruns fmt, clippy and the tests. E2E tests (`crates/cli/tests/e2e.rs`) run the real binary and must pass on both an elevated and a non-elevated machine.

## CI and housekeeping
- The check to wait for is `check` (`ci.yml`): it always reports. Job `changes` runs `.github/scripts/ci-scope.sh`; a PR that changes only `docs/`, `scripts/`, root `*.md`, `LICENSE` or `.gitignore` skips the Windows job inside the workflow and `check` still passes (D92). Do not add a workflow-level `paths` filter: a required check that never starts blocks the merge.
- A new push to a PR cancels its older run; runs on `master` are never cancelled. In `ci.yml` only `master` saves the build cache. `release.yml` runs every test, `ui_check` included, before it packages.
- Never merge on a red or pending `check`, and never disable, skip or weaken a check or test to get green.
- After a PR shows MERGED: GitHub has deleted its remote branch; switch the checkout to `master` and `git pull --ff-only`; delete the local branch with `git branch -d <branch>` (PRs are merge commits, so `-d` works; if it refuses, the work is not merged: stop and look); `git worktree remove` your worktree; delete any build directory you made. Stop only processes you started.

## Windows shell
- The tool shell is Git Bash or PowerShell 5.1. PowerShell 5.1 has no `&&` or `||`: chain with `;` and test `$?`.
- Git Bash rewrites arguments that start with `/` and mangles backslashes: set `MSYS_NO_PATHCONV=1` for `git show origin/master:path`, write Windows paths with forward slashes, and never put a backslash path into inline interpreter code (a Python heredoc turns `\x` into an error): write a script file with raw strings.
- `AGENTS.md` and `docs/*.md` use CRLF line endings, and `i18n.rs` and the docs hold Vietnamese, Chinese and Japanese text. Keep a file's own line endings (`file <path>` shows them): change it with the Edit or Write tools, or with a script that reads and writes the bytes; never `Get-Content` / `Set-Content` or a shell redirect. Afterwards `git diff --stat` must show only the lines you meant.
- Run PowerShell scripts with `powershell -NoProfile -ExecutionPolicy Bypass -File <script>`.
- A running `diskwatch-gui.exe` cannot be overwritten: rename it (`.old-<short sha>`) before copying the new one, and never stop a process you did not start (an elevated instance cannot be stopped from here anyway).
- A command that may run over about two minutes goes to the background or gets a timeout.

## Prove it on real data (learned from D100 → D102)
D100 assumed that Kernel-Disk has no file key, wrote a test that asserted the assumption, ran a real probe that only checked that rows and totals appeared, and shipped a default view in which almost every file was `<unknown>`.
- What an ETW or PDH field means is a hypothesis until a real elevated run shows it. A unit test with made-up events cannot prove it.
- A real run checks what the user will read: for anything that names things, count the rows without a name and put the number in the PR. A high share is a bug to investigate, not a platform limitation to document.
- Record something as a limitation only after trying the other way of getting it (here: looking the same value up as a file key).
- A new mode is checked with every option and output it combines with (`--cumulative`, export, MCP, the bridge, alerts), and a probe is only evidence if that command really takes the new path.
- When the user reports a symptom, reproduce it where they see it (GUI, CLI or MCP) before explaining it. State a cause only when it has been checked; otherwise say it is a guess.

## Spend the machine carefully (the user, 2026-12-09: Rust builds and tests cost too much)
This is the machine the user is working on. Memory and disk are shared with their own programs.
- While working, check only what changed: `cargo check -p <crate>`, then `cargo test -p <crate> <filter>`. The whole workspace (`clippy --workspace`, `test --workspace --exclude diskwatch-gui`) runs once, right before the commit. Do not run it again for the same tree; CI runs it too.
- Docs-only changes: build and test nothing.
- One heavy cargo job at a time, never two in parallel. Keep the user's machine usable: `CARGO_BUILD_JOBS=4`.
- Release builds only to install or to measure something real.
- No extra `CARGO_TARGET_DIR`. If one cannot be avoided, delete it in the same turn.
- Mutation testing costs hours: ask first with the mutant count, run only the changed code (`--in-diff`), at most `-j 2`, and never while measuring performance or event loss.
- Real elevated probes: put the questions into one run, as short as they allow; every run also asks the user to click.
- Screenshots only for the changed scenes (`DW_SHOTS_FILTER`).

## UI checks without taking over the machine
The GUI is checked headless by `crates/gui/src/ui_check.rs` (D53): the real `App` runs in `egui_kittest` on the demo source with an injected clock, driven by synthetic egui input, rendered by a software wgpu adapter. No window is ever shown.
- E2E checks (several minutes in a debug build; run by the release workflow, locally only when the user asks, not by the CI of a PR): `cargo test -p diskwatch-gui ui_check`
- Screenshots (PNG of every scene in en/vi/zh/ja at 1296x839, 950x670 and 760x700; the `-520` scenes once at 520x670): `DW_SHOTS_DIR=<folder> cargo test -p diskwatch-gui ui_check::shots -- --ignored` (PowerShell: `$env:DW_SHOTS_DIR='<folder outside the repo>'` first). The test is `#[ignore]` unless asked; `DW_SHOTS_FILTER=<text>` keeps only the files whose name contains the text. Output goes OUTSIDE the repo (for example `<repo>\..\<repo>-shots\headless`); never commit the PNGs.
- To look at a picture, open the PNG with the Read tool. To add a scene or a check, extend `SCENES` / `scene()` and the tests in `ui_check.rs`; use `crate::clock::advance` for time, never `sleep`.

## UI review rules
The user follows the GUI on a real screen; a label that exists in the widget tree is not proof that it can be seen. These steps apply when the user asks for a UI check; otherwise write the checks of 1-4 with the change, leave running them to the release workflow, skip 5, and say in the report that nothing was looked at.
1. Every display mode (tabs, side by side, monitor, a disk in its own window) has a scene or check in `ui_check.rs`.
2. Check several widths, including a middle one (about 950x670) and a narrow one, not only 1296x839 and 760x700.
3. Check geometry: buttons, text and columns lie inside the visible area and not under a scroll bar. Finding a label by name is not enough.
4. Test data includes bad cases: long paths, hundreds of rows, very large numbers, all four languages.
5. Render PNGs of the changed scenes and open them before reporting the work as done; `scripts/compare-shots.ps1 <before> <after>` lists the files that changed.
6. A review report names the scenes, sizes, modes and languages that were not checked.

Not met yet (remove a line when it is fixed):
- Many checks only count labels (for example `tables_keep_name_read_and_write_at_every_width`); a few check geometry or pixels.
- The demo data has 9 fixed event sources and short paths (about 60 characters at most); only the crowded scenes of D95 add hundreds of rows with longer paths.
- `every_scene_builds_and_draws_something` runs in English at 1296x839 (except `idle-disk`), plus `findings-cards` in all languages at 760x700. `shots` is `#[ignore]`, so CI makes no pictures.

## Clean up every process a test or script starts

- Whatever a test or script starts (headless browser, dev server, helper) is stopped on every path: pass, fail, timeout, Ctrl+C, and a hard kill of the runner (a detached watcher or a job object).
- Do not trust the spawned PID. Edge and Chrome relaunch themselves and the first process exits at once, so a tree kill of that PID finds nothing. Give each launch a unique `--user-data-dir`, stop every process whose command line holds that name, then delete the profile.
- After a test run, check that nothing it started is left (search command lines for the run's temp prefix) and report leftovers. Stop only processes you started.
