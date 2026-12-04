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

## Bridge and alerts
- A `sustained_io` alert (5 minute average) was far above the process table for the same minutes.
  D83 fixed one cause (the app keeps 120 s but divided by 300); whether that explains all of it is
  not verified.
- Through the bridge only the top 20 rows of the last 120 s exist, so the files behind an alert
  cannot be listed once the burst is over.

## Install and sessions
- Replacing a running `diskwatch-gui.exe` by renaming it makes the next instance treat the old
  window's trace as a leftover (the image name no longer matches) and stop it (D32).

## Tests
- On one Windows 10 PC, six row selection checks in `ui_check` fail when run in parallel (also on
  unchanged `master`, d6d7c84) and pass with `--test-threads=1`; CI is green. Cause unknown.
