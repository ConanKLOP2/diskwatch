# diskwatch design

## Data sources
1. **ETW** (admin): `Microsoft-Windows-Kernel-File` gives file name, read/write size, file object, process. The kernel `DiskIo` events of a system logger session (D112; before it the `Microsoft-Windows-Kernel-Disk` provider) give DiskNumber, bytes, service time; this second, long-lived session only exists for the disk level (D100) and `--disk-io`. For the disk level it also takes the kernel thread and process events: a disk event is given to the process of its issuing thread, kept in bounded tables by event time so that a thread or process that has ended is still known (D112). File events carry no disk number: map path -> volume -> disk with `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`.
2. **PDH** (no admin): `PhysicalDisk(*)\Disk Read Bytes/sec`, `Disk Write Bytes/sec`, `Avg. Disk Queue Length`, `Avg. Disk sec/Transfer`, `% Idle Time`: per-disk totals and a cross-check for ETW. `LogicalDisk(*)` gives the same rates per drive letter, plus free space.

## ETW crate choice
`ferrisetw` is a safe wrapper and keeps our `unsafe` tiny, but adds a dependency that must be audited and can lag behind Windows changes. The `windows` crate gives full control (`StartTraceW`, `OpenTraceW`, `ProcessTrace`) at the cost of more `unsafe`. Decision (D2): start with `ferrisetw` behind the `etw` crate boundary; because `core` only sees `IoEvent`, the choice is reversible.

## Privilege split
D3: by default the whole tool runs elevated for ETW. Without admin a program cannot trace, so on its own it has no process or file data: the commands that need ETW say so, and the per-disk PDH figures still work (`disks`, the GUI, MCP). D33 adds the first half of the split: the elevated GUI can serve its data on a named pipe (`\\.\pipe\diskwatch-bridge`) to an unprivileged `diskwatch mcp`. D75 adds the other half as an opt-in mode: `diskwatch collector`, a headless elevated process that `tui --connect-collector`, `diskwatch-gui --connect-collector` or the GUI button start through a UAC prompt, sends per-second counter rows over a second pipe to that one unprivileged program, which aggregates, watches and draws them (`Live::connect`). It is not a service: it lives exactly as long as its client. The trade (unredacted data in a medium-integrity process) is in `docs/SECURITY.md`. No TCP, ever.

## Architecture
`core` (pure) <- `etw`, `pdh` (producers of `IoEvent` / disk samples) <- `cli` / TUI, `gui`. `core` has no Windows dependency, so it is unit-tested everywhere. `unsafe` is confined to the Windows boundary: `etw`, `pdh`, `ipc` and a few spots in `cli` and `gui`.

| Crate | Role |
|---|---|
| `core` | `IoEvent`; `Aggregator` = per-disk ring buffer of one-second buckets (default 300 s) with per-process and per-file counters and a key cap (overflow folds into an "other" entry, D5); `top_*` queries; `VolumeMap` (drive letter / `\Device\HarddiskVolumeN` -> disk numbers); lost/unnamed/unmapped counters; `report`, `watch`, `watch_presets`, `filter`, `target`, `reconcile`, `delta`, `cache`, `profile`, `alert_log`, `finding_log`, `error_log`, `update_info`, `fmt`, `buildinfo` |
| `etw` | Kernel-File collector (`ferrisetw`), response time from OperationEnd (D23), rundown request (D15) and system logger name rundown (D81), disk events from a system logger session (D112), volume map refresh (D41), service labels for `svchost.exe` (D30) |
| `pdh` | PDH counters per disk and per drive letter (bytes/s, queue, latency, idle time, free space) and disk bus type (NVMe detection), no admin |
| `cli` | `disks`, `top`, `export`, `tui`, `watch`, `run`, `compare`, `update`, `mcp`, `collector`, `version` and the end-to-end tests that run the real binary |
| `ipc` | named-pipe bridge: DACL for the current user, one first instance, size caps, opt-in; the server enforces the privacy ceiling (D33). `ipc::collector` (D75): the protocol, pure state machine, identity checks, server and client of the elevated collector; the delta buffer it drains is `core::delta` |
| `mcp` | stdio JSON-RPC server. Read-only tools `get_status`, `list_disks`, `disk_history`, `top_processes`, `top_files`, `find_anomalies`, `get_alerts`, `get_update`; `request_update` only asks the user to install (D115). Three fixed-text prompts (D130). Uses the bridge when it is on, otherwise collects locally (D27, D33) |
| `ai` | opt-in Anthropic Messages client: exact request preview, redacted report, key in memory only, rate limit (D28) |
| `gui` | `diskwatch-gui` (egui + `egui_dock`): one panel per disk or drive letter (D103), dock layout, Findings pane, Settings sheet; texts in `i18n.rs` (en, vi, zh, ja) |

### Watchdog (`core::watch`, D29, D37, D46)
Long-term rules over the aggregator: `sustained_io` (average over 5 minutes, active in most seconds) and `repeated_read` (one process re-reading one file; it waits a few seconds for the file size, and if the size stays unknown it needs four times the threshold, D46). Warm-up, clearing at a lower level, de-duplication by disk, image and service label (not pid), snooze, per-session ignore list and a series cap keep it bounded. Suggestions are text only; diskwatch never runs commands. New alerts are appended to the alert log (D34, no file names unless asked).

### Report and redaction layer (`core::report`, D26, D45)
One `Report` structure feeds the local anomaly rules (`analyze`, named `Thresholds`, per-hardware profiles), the MCP server, the bridge and the AI panel. `redact` is the one place where privacy is enforced: default is no file names, process names kept; `Extension` keeps `C:\*.ext`; full paths only on explicit opt-in. `limit_alerts` does the same for alerts. Everything diskwatch itself sends off the machine (the AI analysis), and everything the MCP server and the bridge hand out, goes through them. Unredacted data is handed to another diskwatch process only over the local pipe of the elevated collector (D75); an export follows its own rule (below).

### Structured params (D56, D63)
Alerts and findings carry an optional `params` enum with the numbers and the few names behind the text. The English `detail`/`title` are built from the params in one place, so text and numbers cannot drift, and front ends can localise (the GUI does for findings and alert cards). Wherever redaction drops a name or text, the params shrink to numbers only (`numbers_only`, `limit_finding_params`). The wire format is additive: an old peer reads `None`.

### Cache flag (D49)
Kernel-File reports file-system reads, including cache hits. `core::cache::classify` compares the disk's physical read bytes (PDH) with the series' file-level read bytes and sets `Alert::cache_served` (`MostlyCache` below 0.5, back to `DiskBacked` at 0.7). It is only a flag: nothing is filtered, hidden or downgraded; with no PDH data there is no flag.

### Settings persistence (D59)
On by default in the window (D128; never in the demo). `%LOCALAPPDATA%\diskwatch\settings.json` holds a closed whitelist of UI choices (language, appearance, table units, measurement level, threshold profile, averaging window, switches, graph time range, section heights, dragged column widths, layout preset, the update folder). Never names, alerts or filters, and no path except the update folder the user typed (D114). Writes are atomic and debounced; turning it off deletes the file and leaves an empty `settings.off`, so that it stays off. The other files diskwatch keeps on disk are the alert log (D34), the error log (D35) and, only with "Keep log" on, `findings.jsonl` (D79).

### Export (D68)
`diskwatch::export` (the pure library half of `cli`, which the GUI already links) renders an `Aggregator` as CSV or JSON: all disks or one `--disk`, optionally one `--volume`, with a stable column order and the old columns in their old places. File paths are dropped by default (the file rows are left out; process names stay, as in `redact`); `include_paths` brings them back. `summary` leaves out the per-second history. CSV cells starting with `=`, `+`, `-` or `@` get a leading apostrophe. Two callers: `diskwatch export [--include-paths] [--summary]` (collects N seconds, then prints or writes `--output`) and the GUI's "Export history..." in the Settings sheet (the in-memory history, written only when the user presses the button, to a path typed and validated in `gui/src/export_ui.rs`, never over an existing file without an explicit per-path confirmation). The bridge was not extended: its history is a redacted list of rates, a different and lossy format, so `--from-app` would have been a second format.

### Headless UI harness (D53)
`crates/gui/src/ui_check.rs` runs the real `App` in `egui_kittest` on the demo source with an injected clock (`clock::advance`), driven by synthetic input and rendered by a software wgpu adapter. No window, no OS input. It is part of `cargo test`, but the CI of a PR skips it (`release.yml` runs it, D118); screenshots are an opt-in ignored test writing outside the repo.

### Network, virtual and spanned targets (D70)
`core::target` is pure: `VolumeKind` (local, network, virtual, removable, unknown), `path_kind` (the form of a path: UNC in its three spellings, the redirector devices, RAM disk and virtual-disk device names), `kind_from_drive_type` (the `GetDriveType` result), `VolumeNote` (kind plus how many disks back a volume) and `KindTally` (events and bytes per kind). `VolumeMap::target` answers, for a path, its kind and whether it reaches a disk: a mapped volume gives its recorded kind, a drive letter marked off-disk (mapped network drive, RAM disk, optical drive: `etw::volumes` asks `GetDriveTypeW` for every letter no local volume owns) gives that kind, anything else is judged by its form. The decoder counts every named I/O in `DecodeStats.attributed` (reached a disk) or `DecodeStats.not_attributable` (did not; `unmapped` is exactly the size of that bucket), so the second never touches a disk's numbers. `VolumeMap::notes` gives the kind and span per volume name; they reach the CLI (`disks`, the stats lines), the GUI (`VolumeInfo.note`, Storage table), `VolumeReport.note` (MCP `list_disks`, additive on the bridge).

## Honest limits
- File-level I/O includes cache hits; physical I/O does not. Per-file numbers can exceed per-disk numbers. The cache flag (D49) is a hint, not proof; at the file level, "Disk N" for a file is only its volume's disk.
- Files opened before the trace started have no name. The Kernel-File rundown of D15 delivers almost nothing, so a short system logger session replays the names of open files at start (D81; off with `--no-name-rundown`); what stays unnamed is counted (`unnamed`) and never hidden. A rundown cannot name a handle that was opened and closed during the trace (its Create event names it, or the event was lost and is counted); what could help there is event ordering, see D70.
- A volume spanning several disks (VHD, Storage Spaces, dynamic RAID) is attributed to the disk of its first extent (D4); the extent-0 mapping is a known approximation, and since D70 it is flagged `spans N disks` wherever the volume is shown.
- Network, virtual (RAM disk, `\Device\VhdHardDisk...`), removable-without-disk and unidentified targets are never attributed to a physical disk: they are counted by kind in `not_attributable` (events and bytes) and shown as a note (D70). A mounted VHD or a Storage Spaces volume with a single extent is still reported as `local`: neither the path form, `GetDriveType` nor the extent list tells it apart, and asking the storage stack for the bus type of the backing disk was left out (unverified).
- ETW can drop events under load: the lost count is shown, but the missing bytes are not recoverable.
- Process names are looked up by PID and cached for up to 30 s, so a reused PID can briefly show the old name.
- File paths of other users need admin.
- Data stays in memory except the files listed under Settings persistence (the settings file and the alert and error logs are on by default) and what the user explicitly asks to write (for example an export).

## Status against docs/BRIEF.md
Milestones: M0 this doc + skeleton + CI, M1 core aggregation, M2 PDH, M3 ETW + mapping, M4 CLI, M5 TUI, M6 packaging.

Done: per-disk totals, process and file tables with a history ring, CSV/JSON export (also of the running GUI buffer, D68), filter (one syntax for CLI, TUI, GUI and MCP, D69), per-volume (drive letter) activity (D66), TUI and GUI, MCP, packaging. Still open:
- Physical versus file I/O: the reconciliation line is per disk (D67, next to the cache flag); physical figures per process and file come from the disk level (D100, D112), where some rows may have no name.
- Elevated collector split: built as an opt-in mode for the TUI and GUI (D75); the default is still the elevated app. Not done: a service, `top` / `watch` / `export` / `run` / `mcp` over the collector, the disk level and `--disk-io` through it. The UAC launch itself is unverified.
