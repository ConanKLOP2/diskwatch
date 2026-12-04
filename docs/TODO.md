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
