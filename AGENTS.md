# Rules for diskwatch (Rust, Windows disk activity monitor)

Per-disk / per-volume view of which processes and files read and write. Read `docs/BRIEF.md`, `docs/DESIGN.md`, `docs/DECISIONS.md` first.
Language: chat answers and user-facing text are Vietnamese; code, comments, commit messages and these agent files are English.

## Layout
| Path | Content |
|---|---|
| `crates/core` | pure aggregation (no Windows dependency): events, ring buffers, per-disk/process/file counters, top-N, path-to-volume parsing |
| `crates/etw` | ETW collector (thin unsafe, M3) |
| `crates/pdh` | PDH per-disk counters (M2) |
| `crates/cli` | `diskwatch` binary (M4) |

## Rules
- `cargo fmt --all` before every commit; `cargo clippy --workspace --all-targets -- -D warnings` must pass; `cargo test --workspace --no-fail-fast`.
- Untrusted numbers (event sizes, lengths, counters) use `checked_*` / `saturating_*` / `try_from`, never a bare `+ - *` or `as`.
- Every `unsafe` block has a `// SAFETY:` comment; keep `unsafe` small and inside `etw` / `pdh`.
- Every new behaviour is an option the user chooses; defaults keep the safe behaviour.
- File names reveal what the user does: keep data in memory, write nothing to disk unless asked, never use the network. Local IPC only (named pipe), never a TCP port.
- Never leave an ETW trace session alive: stop and delete it on exit, clean stale sessions at start.
- Record decisions in `docs/DECISIONS.md` (D1, D2, ...).
- Tests must fail when the guarded code is broken; no fixed-sleep asserts. Tests never touch real machine state.
- One branch and one PR per group of changes; merge when CI is green on the exact head (`gh pr merge N --merge --match-head-commit <sha>`). No GitHub repo exists yet: ask the user before creating or pushing anything.
- Commit messages: English, end with the session attribution line. PR body in Vietnamese with **Đã kiểm chứng** and **Chưa kiểm chứng**.
