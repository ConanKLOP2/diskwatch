# Open work

Things known but not done. Remove a line when the change that settles it lands; decisions go to
`DECISIONS.md`.

## Events without a file name
- PR #63 (D87: name tables drop old names only, rundown again, counters in the bridge status) is
  open: merge it, then check on a real elevated run.
- With zero table drops there were still about 2,000 unnamed events a minute (about 884 MB in 26
  minutes). Cause unknown (NTFS internal streams are a guess). Next step: count unnamed events and
  bytes by process, numbers only.
- One session of 91 minutes with builds reached 5 million unnamed events. A full name table is the
  suspect, not confirmed. With D87 installed, read the counters after a long session with builds.
- After D87 "table clears" counts dropped halves: reword the label in the GUI (4 languages), the
  CLI stats line and the docs.
- The system rundown (D81) is not retried when no system logger is free.

## Bridge and alerts
- A `sustained_io` alert (5 minute average) was far above the process table for the same minutes.
  D83 fixed one cause (the app keeps 120 s but divided by 300); whether that explains all of it is
  not verified.
- Through the bridge only the top 20 rows of the last 120 s exist, so the files behind an alert
  cannot be listed once the burst is over.

## Install and sessions
- Replacing a running `diskwatch-gui.exe` by renaming it makes the next instance treat the old
  window's trace as a leftover (the image name no longer matches) and stop it (D32).

## Not seen with own eyes
- The cache badge of an alert after the small text change (the demo data has none).
