# Open work

Things known but not done. Remove a line when the change that settles it lands; decisions go to
`DECISIONS.md`.

## Events without a file name
- D87 (name tables drop old names only, rundown again, counters in the bridge status) is merged:
  check it on a real elevated run.
- With zero table drops there were still about 2,000 unnamed events a minute (about 884 MB in 26
  minutes). Cause unknown (NTFS internal streams are a guess). A real run (D89 counters) put
  96% of 807 MB on System and link.exe. Their bytes are now split by kind (D91): next, read the
  split on a real elevated run during a build.
- Measured on 2026-12-05 with a probe that uses the product decoder (one elevated run of 612 s on
  one machine, load mostly mutation testing and a browser, no ETW events lost; the probe is not
  merged): 2.89 GB unnamed against about 33 GB named; `link.exe` 1.49 GB, `System` 578 MB,
  `msedge.exe` 558 MB, `rustc.exe` 129 MB.
  - 90% of the unnamed bytes were paging I/O (`link.exe`: all synchronous paging). Paging alone
    does not lose the name: over 11 GB of paging I/O was named, and new files written through a
    mapping were named. Of the probe's own cases only a file made before the trace and written
    through a mapping came out unnamed (under `System`).
  - Three file keys held about 96% of the `link.exe` part: no NameCreate, NameDelete or product
    rundown named them during the trace, a rundown at the end listed them.
  - A rundown at the end listed the keys of about 58% of the unnamed bytes; with keys named only
    later by NameCreate or NameDelete about 67%; about 33% no source named. Upper bounds: a key
    address can be reused.
  - NameDelete (event 11) arrives under the same keyword; the measured build ignored it (D93
    now takes the name away, without learning the name the event carries). 305 MB of unnamed
    events had a key named later by NameCreate or NameDelete and by no product rundown.
    D93 also lets a rundown that begins after a deletion name the key again.
  - Ideas, none tried: run the system rundown again now and then; learn from NameDelete; credit
    unnamed bytes when the name arrives later. Attribution to `IssuingThreadId` was not measured (D93 counts it).
- One session of 91 minutes with builds reached 5 million unnamed events. A full name table is the
  suspect, not confirmed. With D87 installed, read the counters after a long session with builds.
- D121 learns the name from `NameDelete` (credited bytes in `credited_by_delete`): check on an
  elevated run with builds that `clippy-driver.exe` and `System` bytes now show up under files.
  The bytes of `claude.exe` (about 127 MB in one report) had no key named later by anything:
  measure them first (open before the trace, not in the rundown?).
- D105 added counters to measure the NameDelete idea and the rundown: in an elevated run with
  builds, read `key got a name delete later` with `no longer watched for a name delete`, and the
  rundown lists and names they added.

## Bridge and alerts
- A `sustained_io` alert (5 minute average) was far above the process table for the same minutes.
  D83 and D106 fixed two causes (a divisor longer than the data); whether that explains all of it is
  not verified. Left as designed (D29): the numbers of an alert stay as last measured while it waits
  to clear, and it sums every PID of one image while the table lists each.
- Not checked on a real machine: `get_alerts` through the bridge after a real burst, showing `ended`
  with `top_files` (D106).

## Disk events from the system logger (D112)
An elevated run showed rows, 0 lost events in the disk session and no session left behind; it also
showed 36% to 58% of the bytes under `<unknown>` in some refreshes, fixed by point (7) of D112,
which is not verified on an elevated run. The commands are in D112.
- The share of disk-level bytes under `<unknown>` or `pid N` with the thread and process events
  (`diskwatch top --level disk --by process --interval 5s --iterations 12` during real work). A
  high share is a bug, not a limit.
- That diskwatch's own system logger delivers the DCStart listing of running threads and processes
  (Microsoft documents it for "the kernel session"). The design does not need it: running threads
  are asked with `OpenThread`, and an exiting one is told by its End event.
- That `ImageFileName` of the process events is the whole file name (not cut short) and agrees with
  the names of the file level. Bytes that are not UTF-8 show as U+FFFD once the process has ended
  (which code page the kernel writes them in is not checked).
- What the thread and process events add in CPU and buffer use, and that the disk session still
  loses no event while many threads start and stop (a build).
- The numbers of the disk level against PDH. The cause of the Kernel-Disk provider's silence is
  unknown.
- Seen elevated: a file that a program had already opened and kept writing through stayed
  `<unknown>` at the disk level, while files opened during the trace were named. Cause unknown;
  not compared with the file level or an older build on the same file.
- The share of disk-level rows without a file name. A key reused by a file that no traced operation named (mapped
  writes only) keeps the name of the earlier file when Windows reports no deletion (D112 point 8).
- That `HighResResponseTime` gives plausible response times, and that `ByteOffset` still splits two
  volumes of one disk.
- That the name rundown still brings names while the disk session runs, also on its reseed.
- The case of no free system logger on a real machine (only simulated).
- A disk session stopped by somebody else (`logman stop <name> -ets`): that its reading thread
  returns, so the notice and the PDH fallback appear.
- That the 2 s a disk transfer waits for its name is enough under load (a file session that lags
  more than that gives rows without a name), and that the timestamps of the two sessions compare.
- Closing the console window of `top`: that both sessions are gone.
- The silent notice on a real screen, and its thresholds against real counters.

Known limits, not planned:
- One disk that delivers no event while another does is not noticed (the counters of all disks
  are judged against one last event).
- With exactly one free system logger the disk session takes it and the name rundown gets none.

## Install and sessions
- Not verified on a live elevated machine (D105): start the GUI as administrator, rename its exe
  while it runs, start a new copy; `logman query -ets` must show both sessions, and none after both
  are closed.
