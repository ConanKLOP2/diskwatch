# Security and privacy model

diskwatch watches what the user does on their disks (process names, file names). Everything below
follows from one rule: **that data stays on the machine unless the user explicitly sends it
somewhere, and the user decides how much.**

## What is collected and where it lives
- Per-disk numbers come from Windows performance counters (PDH, no administrator rights).
- Process and file data come from an ETW real-time session (needs administrator rights). The GUI by default also runs a second session, a kernel system logger for the `DiskIo` events (D100, D112, the "physical disk" level; Settings > Display > Measure turns it off): it adds I/O events by process and disk, with the same file names as the file level where they are known, and writes nothing. For that level the session also receives the kernel's thread and process start and end events (and the list of those already running), to tell which process issued a transfer: kept are thread id, process id, image file name and their start and end times, in memory, in bounded tables (about 30 s after the end). The process events Windows delivers also carry the command line and the user's SID; diskwatch does not read or keep them. `--disk-io` without the disk level asks for no thread or process events. The file session is a
  memory-only session: no `.etl` file is written. Each collector has its own session name
  (`diskwatch-kernel-file-<pid>-<n>-<created>`, `<created>` being the creation time of the owning
  process); a session is stopped on exit, and at start only sessions of **dead** owners are cleaned
  (D32, D105); the disk event session is named, stopped and cleaned the same way, so at most
  three sessions of one collector exist at once, two of them system loggers (Windows runs at most
  eight system loggers). When a collector starts, one more session (a
  system logger, under a second at work) replays the names of the files that are already open (D81);
  `--no-name-rundown` skips it.
- The watchdog keeps up to 10 file paths with each `sustained_io` alert and its last 20 cleared alerts, in memory only and also with the bridge off (D106). These paths outlive the 120 s history (until pushed out or the program ends), a ceiling raised later also shows them, and neither the alert log, export, findings log nor AI analysis includes them.
- Everything is kept in memory. Nothing is written to disk unless the user asks (the GUI "Keep log" checkbox, D79, off by default: redacted findings to `findings.jsonl` in the log folder, capped at about 4 MiB; `--output`, or the GUI's "Export history..." button, D68: a path the user typed, never over an existing file without a per-path confirmation, and no file names in it unless "Include file paths" is on), with two default-on exceptions (D34, D35): the alert log (it holds process names, so it is not part of the settings file and has its own switch) `%LOCALAPPDATA%\diskwatch\alerts.jsonl` (new watchdog alerts only, no file names unless `--log-paths`, capped at about 2 MB), and the error log `errors.jsonl` in the same folder (D35: panics and collector failures, capped at about 1 MB). The window also keeps its settings unless the user turns that off (D59, D128, GUI Settings > Privacy & storage > Remember settings, on by default, never in the demo; off deletes the file and leaves an empty `settings.off`): `settings.json` in the same folder, holding a version number and a whitelist of UI choices (language, appearance, table units, measurement level, threshold profile, averaging window, switches, section heights, table column widths, layout preset, the update folder), never process names, file paths, alerts or filters (the one path is the update folder the user typed, D114); written atomically only on change, deleted at once when the switch is turned off, read with a 64 KiB cap and per-field validation. Turn the logs off with `diskwatch watch --no-log` / `--no-error-log` or the GUI checkbox / `--no-error-log`; delete the files any time.
- The row menu of the GUI tables (D60) can launch exactly one external program: `%SystemRoot%\explorer.exe /select,<path>` ("Open containing folder"), through `std::process::Command` with the path as ONE quoted argument (`/select,"path"`, `raw_arg`; the path cannot hold a quote), no shell, only for an absolute local drive path that passes `row_select::explorer_select_arg` (no UNC or device path, no wildcard, quote, stream or control character, no `..`, no component ending in a dot or space). Everything else in that menu stays in memory (clipboard, filter, hidden rows, the existing Ignore).

## What can leave the process
| Channel | Default | Who decides | What is enforced |
|---|---|---|---|
| `diskwatch update` | only when run by the user or by the window's Install button (after one confirmation) | the user | looks in one local folder, typed by the user, for a newer build, never downloads anything; installing takes only the two known file names, checks the SHA-256 of the bytes it is about to write against the one that was found and shown, and keeps the old files as `.old`; the folder is saved in `settings.json` as `update_folder` only with Remember settings (D113, D114) |
| `diskwatch mcp` (stdio) | on when an agent starts it | the agent's operator | file names hidden by default (drive + extension only); `--allow-full-paths` (then full paths are also what `top_files` answers by default), `--hide-process-names`; 1 MB input / 64 KB output caps; local only, no sockets; `request_update` can only make the app ask the user to install a newer build from their update folder, it installs nothing (D115) |
| MCP bridge (named pipe) | **off at every start**, never remembered | the user, in the elevated app | the user's ceiling (paths None/Extension/Full, process names) is applied by the **server** on every response with `redact` / `limit_alerts` (also to the files kept with a `sustained_io` alert and to cleared alerts: no file at None, patterns at Extension); DACL: current user (+ Administrators for the elevated server's own instances); remote clients rejected; first-instance flag; ≤ 4 simultaneous connections; 30 s idle timeout; size caps |
| AI analysis (Anthropic API) | **off**, per use | the user (consent checkbox + key) | redacted report only (no file names by default), exact preview before sending, https only, 30 s minimum between requests, auto mode off and never faster than 5 min, key in memory only and scrubbed from every error |
| Elevated collector (named pipe, D75): `tui --connect-collector`, `diskwatch-gui --connect-collector` or the GUI button | **off**; each start is a Windows UAC prompt | the user | **unredacted** process names and full file paths of every user and of SYSTEM go to the one unprivileged program that started the helper; one instance, local only, DACL for the user, explicit medium integrity label that also forbids reading up; both ends verify each other (below); the helper writes no file, starts no process, accepts three fixed requests made of integers |
| `diskwatch run -- <command>` (a program the user starts, which can do anything) | only when typed | the user | **the command and all its descendants run with diskwatch's Administrator token** (known limit: no de-elevation, D74); one warning line with the program's path on stderr before it starts; a bare name is looked up in System32, then the absolute folders of `PATH`, never implicitly in the folder of diskwatch.exe or the current folder; `PATH` folders that can be written without Administrator rights are searched too |
| Alerts | on (can be switched off) | the user | text only; diskwatch never runs a command; a `Restart-Service <name>` suggestion is only built from a validated service name |

## Honest limits
- While the bridge is on, **every process of the same Windows account** (including an AI agent)
  can read what the ceiling allows. That is the point of the feature and the reason it is off by
  default and starts at "no file names". If UAC elevates through a different administrator
  account the SIDs differ and the unprivileged client cannot connect.
- Start-up cleanup identifies the owner of a session by pid and process creation time, so a renamed running diskwatch keeps its trace; when the process cannot be opened or queried the session is kept. Sessions named by an older version (no creation time) are still judged by the image name (`diskwatch.exe` / `diskwatch-gui.exe`), and an older version leaves leftovers of the new form alone (D105).
- ETW data is file-level: it includes cache hits and cannot see everything the disk does.
- Process names are taken by pid when first seen; a reused pid can show a stale name.
- `core` produces alert titles and details in English only (alert log, CLI, MCP); the GUI phrases them in its own language from `Alert::params` (D61).
- The Anthropic API was never called with a real key by the authors; it is tested with fake
  transports and a loopback server.
- ETW and the bridge across an elevation boundary were verified on a CI runner (which is elevated)
  and with fake servers, not by a human on a daily-driver machine.

## The elevated collector (D75)
`diskwatch collector` is the reverse of the MCP bridge: a small elevated process traces ETW and a
normal-rights `diskwatch tui` / `diskwatch-gui` shows the data. What it buys: the GUI toolkit, GPU
stack, AI client, export, Explorer launch and settings file do not run with an Administrator token.
What it costs: **while it runs, the process names and full file paths of everything on the machine
live in a medium-integrity process, so any program of the same user can read them** (its memory, UI
Automation, the console it runs in, a DLL or code injected into it). With the elevated GUI it
cannot. It is a trade, not an improvement in every respect, and it is opt-in; the UI says so at the
button.

- **There is no manual mode.** The helper needs `--pipe-id`, `--client-pid` and `--client-start`
  (all three), and serves only that process. A helper that waited for "whoever connects" would hand
  everything to any program of the user that runs the genuine viewer under a console it owns, with
  no prompt.
- **Helper checks its client** before the pipe exists and again on connect: the process is open and
  not exited, its creation time matches (a reused pid fails), same user SID, same Windows session,
  integrity medium or above, not an AppContainer, and its image is `diskwatch.exe` or
  `diskwatch-gui.exe` in the helper's own folder (ordinal case-insensitive comparison of the full
  path). **The image check only prevents confusion; it is not a security boundary**: injected code,
  a debugger, or the program that started the genuine viewer all pass it. The boundary is the UAC
  prompt the user answers. Approve only a prompt you just asked for.
- **Client checks the helper** before sending a byte: the pipe's owner is Administrators or SYSTEM
  (a program without elevation cannot give a pipe either), the serving process is the one
  `ShellExecuteExW` started, and it runs `diskwatch.exe` from the client's folder.
- **Pipe**: `O:BA`, protected DACL (the user: read/write; `OWNER RIGHTS`: read only), label
  `(ML;;NWNR;;;ME)` so a low integrity process of the same user cannot open it even for reading,
  first-instance flag, one instance, remote clients rejected.
- **Helper hardening**: `diskwatch.exe` is linked with `/DEPENDENTLOADFLAG:0x800` and the
  subcommand calls `SetDefaultDllDirectories(System32)`, so a DLL placed next to a downloaded copy
  is not loaded by name. **A program folder the user can write remains a limit**: whoever can
  replace `diskwatch.exe` gets code run at the next UAC approval (as with "Restart as
  Administrator"). Put the program in a folder only administrators can write.
- **The helper writes nothing** (no error log, alert log or settings), prints only fixed state
  lines, and ends on: goodbye, client closed or exited, no `hello` within 5 s, no request for 30 s
  (a pause of more than 5 s between two passes of its own loop, as after sleep or hibernation,
  starts these two waits again; D76),
  a reply not read within 10 s, no client within 60 s, any protocol or rate violation, ETW or its
  reader thread stopping, Ctrl+C, window close. Closing the window waits for the trace to be
  stopped (and stops it from outside after 4 s). If the process is killed or crashes without
  unwinding, **the ETW sessions stay until the next elevated diskwatch start** (D32); logoff and
  shutdown notifications may not reach a console program that loaded `user32`.
- **Nothing the helper sends is trusted**: line, row and name limits, rows outside the history are
  left out, errors carry fixed text only (never the received line, a path or a name) to
  `errors.jsonl`; UNC and device paths are never asked about on disk. The MCP bridge is stopped for
  the rest of the run as soon as a helper is asked for, and its snapshots never contain helper
  data. The GUI's alert log (process names; file names only if switched on) and export work as in
  the elevated app.
- **Where the identity checks prove nothing**: with UAC switched off (`EnableLUA=0`) or as the
  built-in Administrator every program already runs elevated, so the owner check says nothing.
- **Windows 11 "Administrator protection"** elevates into a separate system-managed account with a
  different SID, so the helper will always refuse (as it does for another administrator's
  password). The UI says so. Unverified, and the SID check must not be relaxed to "fix" it.
- **Not verified on a real desktop**: the UAC launch and a medium client talking to a high helper
  (tests run both ends in one unelevated process; the CI runner is elevated on both ends). See the
  manual steps in D75.

## Reporting a problem
Open an issue on the repository without private data (no file paths from your machine).
