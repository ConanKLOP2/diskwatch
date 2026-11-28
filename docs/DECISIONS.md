# Decisions

- D1: Cargo workspace `core`, `etw`, `pdh`, `cli`; only `core` has logic in M0/M1.
- D2: ETW through `ferrisetw` first, isolated behind the `etw` crate (revisit at M3).
- D3: Run elevated first; split collector/UI over a named pipe later.
- D4: A volume spanning several disks is attributed to its first extent's disk and flagged.
- D5: Counters use `saturating_add`; keys per bucket are capped (overflow goes to an "other" entry).
- D6: `rust-toolchain.toml` pins `stable` (no global default is configured on this machine).
- D7: PDH through the `windows` crate (`Win32_System_Performance`); `unsafe` stays in `crates/pdh/src/sampler.rs`. Rate counters need two collections: the first `sample()` returns an empty list (PDH_INVALID_DATA / PDH_NO_DATA are treated as "no data yet"). MSRV raised to 1.82 (needed by `windows` 0.61).
- D8: Proceed with D2 (`ferrisetw`) and D3 (run elevated first) as proposed; the user asked for the optimal proposal.
