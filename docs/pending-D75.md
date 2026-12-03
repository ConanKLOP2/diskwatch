# D75 (pending): split collector and UI, as an opt-in mode (finishes D3)

Status: **design only, no code**. When implemented, this text is condensed into `DECISIONS.md` (D75) and
the sections of `SECURITY.md` and `DESIGN.md` listed at the end are updated, and this file is deleted.
Statements marked **UNVERIFIED** are assumptions about Windows that the implementation must prove.

## 1. Goal and non-goals

D3 said "run elevated first, split collector and UI later". D33 gave half: the *elevated GUI* serves
redacted data to an unprivileged `diskwatch mcp`. The missing half is the reverse arrangement:

```
 elevated, headless                         unprivileged (medium integrity)
 diskwatch.exe collector  <-- named pipe -->  diskwatch-gui.exe --collector
   ETW session, decoder,       poll /          Aggregator, watchdog, filters, export,
   per-second delta buffer     deltas          PDH, rendering, AI panel, alert log
```

What it buys: the GUI toolkit, GPU stack, AI client (the only network code), file export, Explorer
launch and settings file no longer run with an administrator token. The elevated process only reads
ETW and answers one client.

What it costs (say this to the user in the UI and `SECURITY.md`): the process and file names of **all**
processes now live in the memory of a medium-integrity process. Any program of the same user can
read that memory or inject into the GUI. Today (elevated GUI) it cannot. The split is therefore a
trade, not a strict improvement, and stays opt-in.

Default behaviour is unchanged: without `--collector` and without pressing the new button, nothing
differs. No service, no autostart, no scheduled task, no registry write, no TCP.

## 2. User-visible behaviour

- GUI without administrator rights: next to "Relaunch as administrator" a second button
  "Collect with a small administrator helper". It runs the sibling `diskwatch.exe` with the `runas`
  verb (normal UAC prompt). The GUI stays unprivileged.
- Manual: `diskwatch collector` in an elevated terminal, then `diskwatch tui --collector` or
  `diskwatch-gui --collector` in a normal one.
- The collector's console is visible (started minimised from the button). It prints states only
  ("waiting", "client connected", "stopped: <reason>"), never names or paths. Closing it stops it.
- If the collector goes away the UI keeps the history it has, shows "collector stopped: <reason>"
  and offers the button again (a new UAC prompt). No silent reconnect, no silent re-elevation.

## 3. Command line of the elevated process

```
diskwatch collector                                   (manual)
diskwatch collector --pipe-id <32 hex> --client-pid <u32>   (what the button passes)
```

- `--pipe-id`: exactly 32 lower-case hex digits; the name is always
  `\\.\pipe\diskwatch-collector-<id>`. Without it the fixed name `\\.\pipe\diskwatch-collector`.
  `--pipe-id` and `--client-pid` are required together.
- No path, no output file, no log option, no filter, no profile. The collector **writes no file**:
  `main` must skip `error_log::init` for this subcommand (D35 would otherwise make an elevated
  process write into a user-writable folder, a junction/symlink target). No alert log, no watchdog.
  It reads no environment variable that changes the pipe (the debug-only `DISKWATCH_BRIDGE_PIPE`
  has no counterpart here; tests call the library with a name).
- It never spawns a process.
- The button uses `ShellExecuteExW` with `SEE_MASK_NOCLOSEPROCESS`, the full path of the sibling
  executable, parameters built only from the two values above, and the system directory as the
  working directory (so the current folder is not on the DLL search path).

## 4. What crosses the pipe, and why

This is **unredacted** data, deliberately: the unprivileged UI must show what the elevated UI shows.
It is far more sensitive than the D33 bridge, whose default ceiling has no file names.

| Field | Why |
|---|---|
| second (from the event time), disk number | history buckets, per-disk tables |
| volume name (`C:` or device key) | per-volume view (D66) |
| pid, process image **file name** (no folder, no command line) | process tables, watchdog, service labels (looked up by the client) |
| **full file path** of every attributed operation, of **every process including SYSTEM and other users' processes** | file tables, filter, repeated-read rule, export, "open containing folder" |
| read/write bytes and ops, latency sum and count | all rates |
| quality counters: ETW lost (or unknown), channel drops, unnamed, unmapped, folded rows; `not_attributable` tallies by kind (counts and bytes, no names) | status line, honesty notes |

Not sent: file contents, command lines, environment, user names or SIDs, raw ETW records, file keys
or handles, anything about registry or network. PDH, volume labels, free space, service names and
file sizes are obtained by the client itself without administrator rights. Consequence: the client
cannot stat files it has no right to see, so `repeated_read` (which waits for a known file size)
will not fire for those. This is a known behaviour difference, not worked around by asking the
collector (that would be a client-supplied path).

Nothing is redacted in the collector. A `--no-paths` collector option is not part of this scope.

## 5. Threat model

Assets: the data of section 4; the elevated process itself (code execution, confused deputy);
the single ETW session.

| Attacker / event | Defence | Residual risk |
|---|---|---|
| Network client | `PIPE_REJECT_REMOTE_CLIENTS`, local pipe only | none known |
| Another user on the machine | DACL grants only the launching user; server re-checks the client token user and session | administrators can read anything anyway |
| Low integrity / AppContainer of the same user | an object created by a high-integrity process without a label is treated as medium, so low cannot write up; DACL has no AppContainer ACE | **UNVERIFIED** by a test |
| Same-user medium process connects before the real GUI | server pins the client process (section 6.2); one instance; one client per collector life | injection into the real GUI, or `DuplicateHandle` of its pipe handle, defeats this. UAC and same-user integrity are not a security boundary against that |
| Same-user process squats the pipe name to feed the GUI false data or to collect its requests | client requires pipe **owner = Administrators or SYSTEM** (section 6.3); collector uses `FILE_FLAG_FIRST_PIPE_INSTANCE` and exits if the name exists | denial of service only |
| Same-user process reads the pipe id from the collector's command line | the id is **not** a secret and nothing depends on it being one | races for the name: DoS only |
| Same-user process starts the real collector itself | needs the user to approve UAC; client must be a sibling diskwatch executable | a UAC prompt the user approves by habit; injected client |
| Malicious client input to the elevated process | 1 KiB line cap, three fixed ops, integers only, no strings that reach any OS call, rate limit, first violation ends the process | bugs in serde_json |
| Malicious server input to the client (squatter got past 6.3, or bug) | every field capped and type-checked; timestamps range-checked | wrong numbers on screen |
| Command injection / path use in the elevated process | no request carries a path, name, option or file; the collector writes nothing and starts nothing | none by construction; a test pins the op list |
| Program folder writable by the user (portable zip) | **none**: whoever can replace `diskwatch.exe` or plant a DLL gets code run at the next UAC approval. Same as today's "Relaunch as administrator" | documented limit |
| UAC through a different administrator account | collector refuses (client user differs from its own) | feature unavailable to standard users; use the existing elevated GUI |

## 6. Pipe and identity checks

### 6.1 Creation
Reuse `win::io` unchanged and `create_instance` with these differences: `nMaxInstances = 1`, first
instance flag, `PIPE_REJECT_REMOTE_CLIENTS`, byte mode, and the SDDL
`O:BAD:P(A;;<CLIENT_ACCESS>;;;<user SID>)(A;;0x00020000;;;OW)`. No `FILE_CREATE_PIPE_INSTANCE` for
anyone: there is never a second instance. `sddl_for` gets a sibling function; the bridge SDDL is not
touched. The owner is set explicitly because it is what the client verifies.

### 6.2 Server verifies the client
Before the pipe exists, with `--client-pid`: open that process
(`SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION`) and **keep the handle** for the whole life, so
the pid cannot be reused; require
1. its token user SID equals the collector's own (that SID goes into the DACL),
2. its Windows session id equals the collector's,
3. its image path equals, case-insensitively, `diskwatch-gui.exe` or `diskwatch.exe` **in the
   collector's own folder** (full path, not the bare name used by the bridge).

On connect: `GetNamedPipeClientProcessId` must equal the pinned pid and the handle must not be
signalled. In manual mode there is no pinned pid: the connecting pid is opened, checked with 1-3 and
then pinned the same way. A rejected connection ends the process (button mode) or disconnects and
keeps waiting within the same 60 s deadline (manual mode, so a stray process cannot kill it at once).

Nothing is traced until a client has passed these checks and sent a valid `hello`.

### 6.3 Client verifies the server (all required, fail closed)
1. Pipe **owner** SID, read with `GetSecurityInfo` on the client handle (`READ_CONTROL` is already in
   `CLIENT_ACCESS`), is `S-1-5-32-544` or `S-1-5-18`. A filtered (medium) token has Administrators as
   deny-only and cannot assign it as owner, so a same-user medium process cannot produce such a pipe.
   This is the integrity proof; it does not need access to the server's token. **UNVERIFIED**: owner
   readable through the pipe client handle across the integrity boundary.
2. `GetNamedPipeServerProcessId` image path equals `diskwatch.exe` in the client's own folder.
3. Button mode: that pid equals the pid of the process handle returned by `ShellExecuteExW`.

The client opens with `SECURITY_IDENTIFICATION` (existing `open_pipe`), so the server cannot
impersonate it. It sends nothing before 1-3 pass. There is no "skip verification" switch in release
builds; tests inject the expected owner and path through a library parameter.

### 6.4 Session and nonce
Authentication is the OS facts above, not a shared secret: every channel from the GUI to an elevated
child (command line, a file) is readable by the same user, so a nonce passed that way would prove
nothing. The pipe id (128 bits from `BCryptGenRandom`) only separates launches and makes accidental
or pre-planned squatting unlikely. The server answers `hello` with a random 64-bit `session`; every
later request echoes it with a `seq` that must be the previous one plus one. This catches framing
confusion and a client restarted on a stale handle; it is not claimed as security.

## 7. Protocol (version 1)

Newline-terminated JSON, request/response, client pulls. Separate from the bridge protocol
(`role` and its own constant), so neither client can talk to the other server.

```
-> {"op":"hello","protocol":1,"role":"collector-client"}
<- {"ok":true,"app":"diskwatch","role":"collector","protocol":1,"build":"<version>","session":N}
-> {"op":"poll","session":N,"seq":1}
<- {"ok":true,"seq":1,"now_ms":..,"procs":["a.exe"],"files":["C:\\..."],"vols":["C:"],
    "rows":[[sec,disk,vol|null,pid,proc,file|null,rb,wb,ro,wo,lat_sum,lat_n]],
    "stats":{...},"folded":0,"more":false}
-> {"op":"bye","session":N,"seq":2}
<- {"ok":true}            (then the collector stops the session and exits)
```

- Versioning: exact equality of `protocol` both ways; a mismatch answers an error naming both
  numbers and ends the collector. No negotiation. Unknown response fields are ignored; unknown
  request fields or ops are violations (stricter than the bridge, since the server is elevated).
- No request changes what is collected. There is no config, filter, snooze, file or exec op.

Limits (constants, each with a test):

| Item | Limit |
|---|---|
| request line | 1 KiB |
| response line | `MAX_LINE_BYTES` (4 MiB); the builder stops adding rows before it and sets `more` |
| rows per response | 5000 |
| volume / process name / path | 260 / 1024 / 32 768 bytes; a longer value becomes `<other>` (never truncated into another real path) |
| pending delta keys in the collector | 50 000; further keys fold into `<other>` per (second, disk, volume), counted in `folded`, so disk totals stay right |
| requests | token bucket: burst 8, refill 4/s; exceeding it ends the collector |
| client poll | every 1 s; immediately again while `more`, within the bucket |
| client-side checks | indices in range; `sec` within `[now - history - 5, now + 5]` (a far future second would prune the whole ring); integers via `as_u64` / `try_from`; sums saturate |

## 8. Code shape (reuse of `crates/ipc`)

- `core`: new pure module `delta`: `DeltaBuffer` (key = second, disk, volume, pid, process, file;
  value `Counters`; capped, folding) and `Aggregator::record_counters(...)`, which `record` is then
  expressed through, so there is one code path for bucket, volume-ring and late rules.
- `ipc`: reused as is: `win::io`, `LineReader`, `wide`, SID helper, `open_pipe`, `BridgeError`.
  New: `collector/{proto,wire,server,client}.rs` and `win/peer.rs` (process handle, token user,
  session id, image path, pipe owner). The server is single-threaded and takes a
  `trait Feed { fn start(&mut self); fn drain(&mut self, ..) }` plus a `PeerPolicy`; dropping the feed
  stops ETW. New features of the existing `windows` crate only (`Win32_System_RemoteDesktop`,
  `Win32_Security_Cryptography`, and for the GUI launch `Win32_System_Registry`, which
  `SHELLEXECUTEINFOW` needs). No new third-party dependency. Every `unsafe` gets `// SAFETY:`.
- `cli`: `collector` subcommand (real `Feed` over `diskwatch_etw::session::Collector`, volume refresh
  as in `Live`); `Live` gains a remote backend that fills the same `Aggregator` from deltas, so `with`,
  tables, watchdog, export and cumulative totals work unchanged. `stats` comes from the last response.
  Polling runs on its own thread, independent of UI repaint (a minimised GUI must not time out).
  `tui --collector`.
- `gui`: `--collector` flag, the button, `EtwState::CollectorLost`, i18n (en, vi, zh, ja).

## 9. Lifecycle

```
start -> check elevation, args, pinned client -> create pipe -> wait for client (60 s)
      -> verify -> hello -> start ETW -> serve polls -> exit (stop + delete session)
```

Every exit path drops the feed (hence `Collector::drop`, D32): `bye`; pipe EOF; pinned client process
exits (its handle is one more wait object, or is checked at least once a second); no valid poll for
30 s; client does not drain a response within 10 s; no client within 60 s (ETW never started);
protocol, version or rate violation; Ctrl+C, console close, logoff (existing `ctrlc` "termination");
unwinding panic. After a client is gone the collector **never** accepts another one.

It cannot be guaranteed when the process is killed (`TerminateProcess`, crash without unwinding,
power loss): the ETW session then outlives it until the next *elevated* diskwatch start cleans dead
owners (D32). The unprivileged GUI cannot remove it. Documented, and the lost-collector message says
so.

## 10. Failure modes

| Situation | Result |
|---|---|
| UAC cancelled | existing `RelaunchCancelled` style message, GUI keeps running |
| `diskwatch.exe` missing next to the GUI | button reports it; nothing is launched |
| name already taken | collector exits with a clear error; client never trusts the squatter |
| client verification fails | "the collector could not be verified"; no data accepted |
| different administrator account at UAC | collector refuses and says why; GUI sees the process exit |
| ETW fails to start | `hello` answered with a generic error; collector exits; client logs it |
| sleep / hibernate longer than the idle time, or a frozen GUI | collector may exit; the UI shows it and offers the button (new UAC prompt) |
| overload | `more` drains, then folding; counters show it; never unbounded memory |
| GUI killed | pipe EOF and the process handle both end the collector |
| mismatched versions of the two exes | refused with both protocol numbers |

## 11. Test plan (no elevation needed unless stated; unique pipe names, injected clock, no sleeps as asserts)

- `core::delta`: feeding events directly and through `DeltaBuffer` + `record_counters` gives equal
  tables, histories, volume rings; folding keeps disk totals; caps and saturation.
- Wire: round trip; every cap; wrong types, bad indices, out-of-range seconds, oversize lines,
  unknown ops and fields; the op list is exactly `hello`, `poll`, `bye`.
- State machine (pure, fake clock and fake feed with a drop flag): each exit path of section 9 drops
  the feed; the feed is not started before a verified `hello`; token bucket; `seq` and `session`.
- Real pipe, same process, fake feed: client = the test process (expected image = `current_exe`);
  wrong pinned pid, wrong image path, wrong SID (injected) rejected; second connection refused;
  disconnect and `bye` end the server; SDDL read back from the live pipe.
- Anti-squatting: a pipe owned by the plain user is refused by the strict client policy; the first
  instance flag makes a second server fail. Without elevation, creating the `O:BA` pipe must fail
  with `ERROR_INVALID_OWNER` (this is the property 6.3 rests on); on an elevated machine (CI runner)
  the same test asserts creation succeeds and the owner check passes. Tests pass on both.
- CLI e2e: non-elevated `diskwatch collector` exits with the "needs administrator" message and
  creates no file in `DISKWATCH_LOG_DIR`; malformed `--pipe-id`, or only one of the pair, is a usage
  error; `tui --collector` with no collector fails cleanly.
- Launch: the parameter builder is a pure function (like `relaunch_params`); `ShellExecuteExW` itself
  is never called in a test.
- GUI: headless `ui_check` scenes for the button, connected and lost states (fixed sources).

**Not provable by these tests** and to be listed as unverified in the PR: a real UAC launch, and a
medium client talking to a high server (the CI runner is elevated on both ends). A manual checklist
for the user: press the button; confirm rows appear; `logman query -ets` shows one session; close the
GUI; the collector exits and the session is gone; kill the GUI from Task Manager and check the same.
The feature should not be documented as supported until that check was done once.

## 12. Smallest implementable scope, in order

1. `core::delta` + `record_counters`.
2. `ipc` collector protocol, peer checks, server, client, tests.
3. `diskwatch collector`, remote backend of `Live`, `diskwatch tui --collector` (manual mode works
   end to end).
4. GUI `--collector` and the button.
5. Docs: `SECURITY.md` (new channel row, the trade of section 1, residual risks), `DESIGN.md`
   (privilege split, status list), README, D75.

**Explicitly NOT done:** installed service, autostart, scheduled task; reconnect or several clients;
serving the TUI, `top`, `watch`, `export`, `run` or `mcp` beyond `tui --collector`; launching the
collector from the TUI; `--disk-io` in collector mode (the combination is refused; reconcile uses
PDH); the D33 bridge while the GUI is in collector mode (its switch is disabled: a non-elevated
bridge server has weaker anti-squatting, and would re-serve this data; needs its own review);
redaction or filtering in the collector; encryption or a shared secret on the pipe; use through a
different administrator account; protection against same-user injection into the GUI; code signing or
verifying the binaries' contents; hardening a user-writable install folder; changing `diskwatch run`
(D74).

## 13. Open points for the user

- Is the trade of section 1 (unprivileged memory holds all file names) acceptable for an opt-in mode?
- Should the button appear by default for non-elevated users, or only with `--collector`? Proposed:
  show it, since pressing it plus approving UAC is already an explicit choice.
