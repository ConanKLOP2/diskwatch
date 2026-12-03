# Security and privacy model

diskwatch watches what the user does on their disks (process names, file names). Everything below
follows from one rule: **that data stays on the machine unless the user explicitly sends it
somewhere, and the user decides how much.**

## What is collected and where it lives
- Per-disk numbers come from Windows performance counters (PDH, no administrator rights).
- Process and file data come from an ETW real-time session (needs administrator rights). It is a
  memory-only session: no `.etl` file is written. Each collector has its own session name
  (`diskwatch-kernel-file-<pid>-<n>`); a session is stopped on exit, and at start only sessions of
  **dead** owners are cleaned (D32).
- Everything is kept in memory. Nothing is written to disk unless the user asks (`--output`, or the GUI's "Export history..." button, D68: a path the user typed, never over an existing file without a per-path confirmation, and no file names in it unless "Include file paths" is on), with two default-on exceptions (D34, D35): the alert log (it holds process names, so it is not part of the settings file and has its own switch) `%LOCALAPPDATA%\diskwatch\alerts.jsonl` (new watchdog alerts only, no file names unless `--log-paths`, capped at about 2 MB), and the error log `errors.jsonl` in the same folder (D35: panics and collector failures, capped at about 1 MB). One more file exists ONLY if the user turns it on (D59, GUI Settings > Privacy & storage > Remember settings, off by default): `settings.json` in the same folder, holding a version number and a whitelist of UI choices (language, appearance, threshold profile, averaging window, switches, section heights, layout preset), never process names, paths, alerts or filters; written atomically only on change, deleted at once when the switch is turned off, read with a 64 KiB cap and per-field validation. Turn the logs off with `diskwatch watch --no-log` / `--no-error-log` or the GUI checkbox / `--no-error-log`; delete the files any time.
- The row menu of the GUI tables (D60) can launch exactly one external program: `%SystemRoot%\explorer.exe /select,<path>` ("Open containing folder"), through `std::process::Command` with the path as ONE quoted argument (`/select,"path"`, `raw_arg`; the path cannot hold a quote), no shell, only for an absolute local drive path that passes `row_select::explorer_select_arg` (no UNC or device path, no wildcard, quote, stream or control character, no `..`, no component ending in a dot or space). Everything else in that menu stays in memory (clipboard, filter, hidden rows, the existing Ignore).

## What can leave the process
| Channel | Default | Who decides | What is enforced |
|---|---|---|---|
| `diskwatch mcp` (stdio) | on when an agent starts it | the agent's operator | file names hidden by default (drive + extension only); `--allow-full-paths`, `--hide-process-names`; 1 MB input / 64 KB output caps; local only, no sockets |
| MCP bridge (named pipe) | **off at every start**, never remembered | the user, in the elevated app | the user's ceiling (paths None/Extension/Full, process names) is applied by the **server** on every response with `redact` / `limit_alerts`; DACL: current user (+ Administrators for the elevated server's own instances); remote clients rejected; first-instance flag; ≤ 4 instances; 30 s idle timeout; size caps |
| AI analysis (Anthropic API) | **off**, per use | the user (consent checkbox + key) | redacted report only (no file names by default), exact preview before sending, https only, 30 s minimum between requests, auto mode off and never faster than 5 min, key in memory only and scrubbed from every error |
| `diskwatch run -- <command>` (a program the user starts, which can do anything) | only when typed | the user | **the command and all its descendants run with diskwatch's Administrator token** (known limit: no de-elevation, D74); one warning line with the program's path on stderr before it starts; a bare name is looked up in System32, then the absolute folders of `PATH`, never implicitly in the folder of diskwatch.exe or the current folder; `PATH` folders that can be written without Administrator rights are searched too |
| Alerts | on (can be switched off) | the user | text only; diskwatch never runs a command; a `Restart-Service <name>` suggestion is only built from a validated service name |

## Honest limits
- While the bridge is on, **every process of the same Windows account** (including an AI agent)
  can read what the ceiling allows. That is the point of the feature and the reason it is off by
  default and starts at "no file names". If UAC elevates through a different administrator
  account the SIDs differ and the unprivileged client cannot connect.
- Start-up cleanup treats a session whose owner pid is alive but whose image is not `diskwatch.exe` / `diskwatch-gui.exe` as dead (it guards against pid reuse). A renamed copy of diskwatch can therefore have its session stopped by another instance; keep the original file names (found by an independent Codex review, kept on purpose, D32).
- ETW data is file-level: it includes cache hits and cannot see everything the disk does.
- Process names are taken by pid when first seen; a reused pid can show a stale name.
- Alert titles and details are produced in English only.
- The Anthropic API was never called with a real key by the authors; it is tested with fake
  transports and a loopback server.
- ETW and the bridge across an elevation boundary were verified on a CI runner (which is elevated)
  and with fake servers, not by a human on a daily-driver machine.

## Reporting a problem
Open an issue on the repository without private data (no file paths from your machine).
