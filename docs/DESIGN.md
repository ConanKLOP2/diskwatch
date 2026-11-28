# diskwatch design

## Data sources
1. **ETW** (admin): `Microsoft-Windows-Kernel-File` gives file name, read/write size, file object, process. `Microsoft-Windows-Kernel-Disk` (DiskIo) gives DiskNumber, bytes, service time. File events carry no disk number: map path -> volume -> disk with `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`.
2. **PDH** (no admin): `PhysicalDisk(*)\Disk Read Bytes/sec`, `Disk Write Bytes/sec`, `Avg. Disk Queue Length`, `Avg. Disk sec/Transfer`. Per-disk totals and a cross-check for ETW.

## ETW crate choice
`ferrisetw` is a safe wrapper and keeps our `unsafe` tiny, but adds a dependency that must be audited and can lag behind Windows changes. The `windows` crate gives full control (`StartTraceW`, `OpenTraceW`, `ProcessTrace`) at the cost of more `unsafe`. Decision (D2): start with `ferrisetw` behind the `etw` crate boundary; because `core` only sees `IoEvent`, the choice is reversible.

## Privilege split
First version (D3): the whole tool runs elevated for ETW; without admin it prints a clear error and offers PDH-only totals. Later: a small elevated collector plus a normal-user UI over a named pipe with a restrictive DACL (current user SID only). No TCP.

## Architecture
`core` (pure) <- `etw`, `pdh` (producers of `IoEvent` / disk samples) <- `cli` / TUI. `core` has no Windows dependency, so it is unit-tested everywhere.

core pieces: `IoEvent`; `Aggregator` = per-disk ring buffer of one-second buckets (default 300 s), each bucket holding per-process and per-file counters with a key cap (overflow folds into an "other" entry, so memory is bounded under load); `top_*` queries over a window; `VolumeMap` (drive letter / `\Device\HarddiskVolumeN` -> disk numbers); lost-event counter.

## Honest limits
- File-level I/O includes cache hits; physical I/O does not. Per-file numbers can exceed per-disk numbers.
- Short-lived handles may have no name: use rundown events, else show `<unknown>`.
- Network, virtual disks, VHD, Storage Spaces: a volume can span several disks; bytes are attributed to the first extent's disk and flagged (D4).
- ETW can drop events under load: count and display them.
- File paths of other users need admin; data stays in memory only.

## Milestones
M0 this doc + skeleton + CI. M1 core aggregation. M2 PDH. M3 ETW + mapping. M4 CLI. M5 TUI. M6 packaging.
