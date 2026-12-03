## D73 (pending): graph time range, "Active only" and "Cumulative since start" in the GUI

To be merged into `docs/DECISIONS.md` by the lead.

**Graph time range.** Each disk panel (shared by every pane of that disk) shows 30 s, 60 s, 2 min (default, what the graph always showed) or 5 min: range buttons in a strip above the plot (one cycling button when narrow), the mouse wheel over the graph, `+` / `-` / `0` while the graph has the keyboard focus, `0` or a double click to reset. Ctrl+wheel and Ctrl+0 stay egui's interface zoom. Consequence: over the graph the wheel no longer scrolls the panel body; elsewhere it does.

**Downsampling.** With more seconds than columns (one per 2 points of width) each column draws its highest sample at that sample's own time; the first and newest samples are always kept. No averaging, so a one-second peak keeps its height. The ceiling follows the visible range; with "same scale" it is the highest visible value of every graph, each over its own range.

**5 minutes of rates.** Only per-disk rates are kept longer (`GRAPH_SECS` = 300): `DiskInfo::older` holds the seconds before `history`. The aggregator, the process and file history, reports, AI, copy, export and the bridge still see 120 s.

**Active only** (off by default): only rows with I/O in the last 3 seconds (`ACTIVE_SECS`), in both tables.

**Cumulative since start** (off by default): per disk, counted by the GUI from the one-second history while the switch is on, seeded with what the history still holds (up to 120 s). Opt-in on purpose: with the switch off no name is kept longer than before; switching it off drops the totals. With "Remember settings" the switch is restored and counting begins with the program. The line under the switches says how long the totals span.
- Memory only; never in the settings file, the export, the report or the bridge.
- Bounded: 2000 processes and 5000 (file, process) pairs per disk; past the cap the smallest quarter is folded into `<other>` (no byte lost, a row that comes back can be lower than reality, which the panel says). Sums saturate. Tables show the largest 500.
- A second is added for good when it is 3 s old; younger seconds are shown but read again, so late events within that time count once. Events later than that are missed.
- The totals advance with the UI frames. If none runs for longer than the 120 s history, the uncountable time is shown.
- Copying a row or a table in this mode copies the totals.

**Remembered** only through the D59 opt-in file, as `graph_span` (seconds), `active_only`, `cumulative`: like the section heights, the last choice made on any disk applies to every panel at the next start.

**Not verified:** nothing was run against a real ETW session or a real window; the GUI was checked with the headless harness on the demo source.
