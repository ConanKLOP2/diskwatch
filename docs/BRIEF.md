# Brief for the first session (Vietnamese answers, English code and commits)

This is the original brief, kept as written; lines marked **Outdated** are no longer how the project works. The current design is in `DESIGN.md`, the rules in `../AGENTS.md`, the decisions in `DECISIONS.md`.

## Goal
A Windows tool in Rust, in the spirit of Resource Monitor (Disk tab) but with the missing part: **activity per physical disk / per volume, separated**, not one merged list.
- For every disk (and every drive letter on it): total read and write bytes per second, queue length, response time if available.
- For the selected disk: which **processes** read/write and how much, and which **files** are hit hardest (top N by bytes per second, by IOPS), with path, process, read/write split.
- Live view plus history over the last minutes (ring buffer), export to CSV/JSON, filter by process or path.

## Why
Windows Resource Monitor lists disk activity in one table for all disks. The user has several disks (SSD, HDD, external) and wants to see which disk is busy with what.

## Technical approach to evaluate first (write `docs/DESIGN.md`, then ask the user only what you cannot decide)
**Outdated:** evaluated and decided. Disk events now come from a kernel system logger session, not the `Microsoft-Windows-Kernel-Disk` provider (D112); `ferrisetw` was chosen (D2); the tool runs elevated by default, with an opt-in elevated collector (D3, D75).

1. ETW (Event Tracing for Windows): kernel providers `Microsoft-Windows-Kernel-File` (file name, read/write size, file object, process) and `Microsoft-Windows-Kernel-Disk` / DiskIo events (DiskNumber, bytes, service time). File events do not carry the disk number: map the file path to a volume, and the volume to a disk with `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`. Needs administrator rights: design a small elevated collector and a normal-user UI over a local named pipe with a restrictive DACL, or run the whole tool elevated first and split later. Compare the crates `ferrisetw` and the `windows` crate (`Win32::System::Diagnostics::Etw`); keep `unsafe` small with SAFETY comments.
2. Performance counters (PDH): `PhysicalDisk(*)\Disk Read Bytes/sec`, `Disk Write Bytes/sec`, `Avg. Disk Queue Length`, `Avg. Disk sec/Transfer` for the per-disk totals (cheap, no admin) as a cross-check of the ETW numbers.
3. Honest limits to document: cache effects (file-level I/O vs physical I/O), file names missing for short-lived handles (use rundown events), network and virtual disks, VHD and Storage Spaces mapping, ETW event loss under heavy load (count lost events and show it), privacy (file paths of other users need admin).
4. Reference tools for ideas only, never copy code: Microsoft Resource Monitor, Process Monitor (Sysinternals), WPA/xperf, WinDirStat (not live). Respect licences.

## Suggested architecture
**Outdated:** the workspace also has `ipc`, `mcp`, `ai` and `gui` crates, and the GUI (egui) shows dockable panels per disk, not only tabs (`DESIGN.md`, Architecture).

Cargo workspace: `core` (aggregation: ring buffers, per-disk/process/file counters, top-N, no Windows dependency so it is unit-testable), `etw` (collector, thin unsafe), `pdh` (counters), `cli` (`diskwatch top --disk 1 --by file --interval 1s`, `diskwatch export`), then a UI: terminal UI (`ratatui`) first, later a small GUI (egui or Tauri) with one tab per disk. Local IPC only (named pipe), never a TCP port.

## Working rules (copy the conventions from the maintainer's other project; read-only there)
**Outdated:** `../AGENTS.md` now holds the rules and wins over this list. In particular, some files are written by default (alert log D34, error log D35, GUI settings D59/D128), and the user-started AI analysis is the one use of the network (D28).

- Create `AGENTS.md` and `CLAUDE.md` (CLAUDE.md points to AGENTS.md; "answer the user in Vietnamese") at the start.
- Default `rustfmt` (`cargo fmt --all` before every commit), `cargo clippy --workspace --all-targets -- -D warnings`.
- One branch and one PR per group of changes; merge automatically when CI is green on the exact head (`gh pr merge N --merge --auto --match-head-commit <sha>`, queued when the PR opens).
- Every new behaviour is an option the user chooses; defaults keep the safe behaviour.
- Untrusted numbers (event sizes, lengths, counters) use `checked_*`/`try_from`, never bare `+` or `as`.
- Record decisions in `docs/DECISIONS.md` (D1, D2, ...).
- Collecting file names reveals what the user does: keep data in memory by default, write nothing to disk unless asked, never send anything over the network.
- Do not leave a trace session alive after the tool exits; always stop and delete the ETW session on exit, and clean stale sessions at start.
- The repository exists (https://github.com/ConanKLOP2/diskwatch); work goes through pull requests (AGENTS.md); never push secrets or real paths.

## Milestones
**Outdated:** all milestones are done; open work is in `TODO.md`.

M0 design doc, workspace skeleton and CI (windows-latest: fmt, clippy, test). M1 `core` aggregation with tests. M2 PDH per-disk totals. M3 ETW collector (admin, with a clear error when not elevated) and the file-to-disk mapping. M4 CLI `top` and `export`. M5 TUI with a tab per disk. M6 packaging.
Done when: design approved by the user, skeleton builds, CI green, M1 finished with tests. Report briefly after each milestone.
