# Decisions

- D1: Cargo workspace `core`, `etw`, `pdh`, `cli`; only `core` has logic in M0/M1.
- D2: ETW through `ferrisetw` first, isolated behind the `etw` crate (revisit at M3).
- D3: Run elevated first; split collector/UI over a named pipe later.
- D4: A volume spanning several disks is attributed to its first extent's disk and flagged.
- D5: Counters use `saturating_add`; keys per bucket are capped (overflow goes to an "other" entry).
- D6: `rust-toolchain.toml` pins `stable` (no global default is configured on this machine).
- D7: PDH through the `windows` crate (`Win32_System_Performance`); `unsafe` stays in `crates/pdh/src/sampler.rs`. Rate counters need two collections: the first `sample()` returns an empty list (PDH_INVALID_DATA / PDH_NO_DATA are treated as "no data yet"). MSRV raised to 1.82 (needed by `windows` 0.61).
- D8: Proceed with D2 (`ferrisetw`) and D3 (run elevated first) as proposed; the user asked for the optimal proposal.
- D9: ETW collector (M3) uses `ferrisetw` 1.2 with provider `Microsoft-Windows-Kernel-File` and keywords FILENAME|CREATE|READ|WRITE. Event ids (10 NameCreate, 12 Create, 15 Read, 16 Write) were checked against the manifest on this machine. Pure decoding (`decode`, `names`) is separate from the `unsafe` glue (`session`, `volumes`, `elevation`) so it is unit-tested.
- D10: Known gap: I/O on a file opened before the trace started has no name (no rundown yet), so it cannot be mapped to a disk; it is counted in `DecodeStats.unnamed`, never hidden. Follow-up: request a rundown (EnableTraceEx2 CAPTURE_STATE) or cross-check with PDH totals.
- D11: Without admin, `Collector::start` returns `Error::NotElevated` with a message pointing to an elevated terminal; no session is started. The session name is fixed (`diskwatch-kernel-file`): a stale one is stopped at start and the session is stopped on drop.
- D12: CLI (M4): `disks` (PDH, no admin), `top` (live, per disk), `export` (csv/json to stdout, a file only with `--output`). Ctrl+C is handled so the loops end normally and the ETW session is stopped by `Drop`. CSV text fields starting with `= + - @` get a leading `'` (spreadsheet formula injection).
- D13: TUI (M5) with `ratatui` 0.29: `diskwatch tui`, one tab per disk, files/processes view, sort, filter, window, sparkline of the last 60 s. State, snapshot and drawing are pure and tested with `TestBackend`. In raw mode Ctrl+C is a key, so `q` quits; the ETW session is stopped when the loop returns.
- D14: Packaging (M6): release profile (thin LTO, strip); `release.yml` builds on tag `v*` (or manually, artifact only), zips exe + README + LICENSE with a SHA-256 file and creates the GitHub release. License set to MIT (single `LICENSE` file; the earlier "MIT OR Apache-2.0" had no Apache text). No tag is pushed without the user's go-ahead. No embedded `requireAdministrator` manifest: `disks` works without admin.
- D15: Rundown (follow-up of D10): after the session starts, `EnableTraceEx2(CAPTURE_STATE)` is requested through the session handle from `ControlTraceW` QUERY. Best effort and NOT verified on a live elevated machine; errors are ignored. If it works, files opened before the trace get names; `unnamed` still counts what remains.
- D16: `ratatui` upgraded 0.29 -> 0.30 so `cargo audit` is clean (the 0.29 tree pulled an unsound `lru` and unmaintained `paste`).
- D17: License changed from MIT to GPL-3.0-or-later at the owner's request (stricter, copyleft). Full GPLv3 text from gnu.org in `LICENSE`. Dependencies are MIT/Apache-2.0, which are GPL-compatible. Releases published before this change (none so far) would stay under their old terms.
