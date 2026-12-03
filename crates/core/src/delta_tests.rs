use super::*;
use crate::aggregate::{Aggregator, Config, Filter, SortBy};
use crate::model::IoKind;

fn ev(ms: u64, disk: u32, pid: u32, proc_: &str, file: Option<&str>, bytes: u64) -> IoEvent {
    IoEvent {
        ts_ms: ms,
        disk,
        pid,
        process: Arc::from(proc_),
        file: file.map(Arc::from),
        kind: if bytes % 2 == 0 {
            IoKind::Read
        } else {
            IoKind::Write
        },
        bytes,
        latency_us: (bytes % 3 == 0).then_some(bytes),
        volume: (disk == 0).then(|| Arc::from("C:")),
    }
}

fn limits(keys: usize, string_bytes: usize, other_keys: usize) -> DeltaLimits {
    DeltaLimits {
        keys,
        string_bytes,
        other_keys,
        history_secs: 300,
    }
}

fn take_all(b: &mut DeltaBuffer) -> Vec<DeltaRow> {
    b.take(usize::MAX, &mut |_| true)
}

#[test]
fn through_the_buffer_and_directly_give_the_same_tables_histories_and_volumes() {
    let mut direct = Aggregator::new(Config::default());
    let mut buffer = DeltaBuffer::new(DeltaLimits::default());
    let events: Vec<IoEvent> = (0..600u64)
        .map(|i| {
            ev(
                100_000 + i * 17,
                u32::from(i % 3 == 0),
                (i % 5) as u32,
                ["a.exe", "b.exe"][(i % 2) as usize],
                (i % 7 != 0).then_some(["C:\\x", "C:\\y", "D:\\z"][(i % 3) as usize]),
                1 + i,
            )
        })
        .collect();
    for e in &events {
        direct.record(e);
        buffer.record(e);
    }
    let mut remote = Aggregator::new(Config::default());
    let rows = take_all(&mut buffer);
    assert!(rows.len() < events.len(), "rows are summed");
    for r in &rows {
        remote.record_counters(r);
    }
    assert!(buffer.is_empty() && buffer.name_bytes() == 0);
    let none = Filter::default();
    let now = 111_000;
    for d in direct.disks() {
        assert_eq!(direct.history(d, now, 20), remote.history(d, now, 20));
        assert_eq!(
            direct.top_processes(d, now, 20, SortBy::Bytes, 50, &none),
            remote.top_processes(d, now, 20, SortBy::Bytes, 50, &none)
        );
        let files = |a: &Aggregator| {
            let mut rows = a.top_files(d, now, 20, SortBy::Iops, 50, &none);
            // equal ranks have no fixed order
            rows.sort_by(|a, b| (&a.path, a.pid, &a.process).cmp(&(&b.path, b.pid, &b.process)));
            rows
        };
        assert_eq!(files(&direct), files(&remote));
    }
    assert_eq!(direct.disks(), remote.disks());
    assert_eq!(direct.volumes(), remote.volumes());
    for v in direct.volumes() {
        assert_eq!(direct.volume_disk(&v), remote.volume_disk(&v));
        assert_eq!(
            direct.volume_totals(&v, now, 20),
            remote.volume_totals(&v, now, 20)
        );
    }
}

#[test]
fn a_late_row_counts_its_operations() {
    let mut a = Aggregator::new(Config {
        history_secs: 10,
        ..Config::default()
    });
    a.record(&ev(100_000, 0, 1, "a", None, 2));
    let mut row = DeltaRow::from(&ev(1_000, 0, 1, "a", None, 2));
    row.counters.read_ops = 7;
    a.record_counters(&row);
    assert_eq!(a.late_dropped(), 7);
}

#[test]
fn past_the_key_cap_rows_fold_and_disk_totals_stay_right() {
    let mut b = DeltaBuffer::new(limits(2, usize::MAX, 100));
    for i in 0..10u32 {
        b.record(&ev(5_000, 0, i, "a", Some("C:\\x"), 100));
        b.record(&ev(5_000, 1, i, "a", Some("D:\\x"), 100));
    }
    assert_eq!(b.folded(), 18);
    // two named rows, one <other> row per (second, disk, volume)
    assert_eq!(b.len(), 4);
    let rows = take_all(&mut b);
    let total = |d: u32| -> u64 {
        rows.iter()
            .filter(|r| r.disk == d)
            .map(|r| r.counters.bytes())
            .sum()
    };
    assert_eq!((total(0), total(1)), (1000, 1000));
    let other: Vec<&DeltaRow> = rows.iter().filter(|r| &*r.process == OTHER).collect();
    assert_eq!(other.len(), 2);
    assert!(other.iter().all(|r| r.pid == 0));
    assert_eq!(other.iter().filter(|r| r.volume.is_some()).count(), 1);
}

#[test]
fn an_existing_key_still_adds_when_the_buffer_is_full() {
    let mut b = DeltaBuffer::new(limits(1, usize::MAX, 0));
    b.record(&ev(5_000, 0, 1, "a", Some("C:\\x"), 100));
    b.record(&ev(5_100, 0, 1, "a", Some("C:\\x"), 100));
    assert_eq!((b.len(), b.folded(), b.dropped()), (1, 0, 0));
    // no <other> row allowed: the new key is dropped and counted
    b.record(&ev(5_100, 0, 2, "a", Some("C:\\x"), 100));
    assert_eq!((b.len(), b.folded(), b.dropped()), (1, 0, 1));
}

#[test]
fn the_other_rows_are_capped_and_do_not_use_up_named_rows() {
    let mut b = DeltaBuffer::new(limits(1, usize::MAX, 2));
    b.record(&ev(1_000, 0, 1, "a", None, 2));
    for s in 2..6u64 {
        b.record(&ev(s * 1000, 0, 2, "b", None, 2));
    }
    assert_eq!((b.len(), b.folded(), b.dropped()), (3, 2, 2));
    // an existing <other> row still takes more
    b.record(&ev(2_000, 0, 3, "c", None, 2));
    assert_eq!((b.len(), b.folded(), b.dropped()), (3, 3, 2));
    // taking the rows frees both kinds of room
    take_all(&mut b);
    b.record(&ev(7_000, 0, 1, "a", None, 2));
    b.record(&ev(7_000, 0, 2, "b", None, 2));
    b.record(&ev(8_000, 0, 2, "b", None, 2));
    assert_eq!((b.len(), b.dropped()), (3, 2));
}

#[test]
fn names_are_stored_once_and_the_byte_cap_folds() {
    let mut b = DeltaBuffer::new(limits(100, 30, 100));
    b.record(&ev(1_000, 1, 1, "proc", Some("C:\\0123456789"), 2));
    assert_eq!(b.name_bytes(), 4 + 13);
    // the same names in another second cost nothing
    b.record(&ev(2_000, 1, 1, "proc", Some("C:\\0123456789"), 2));
    assert_eq!((b.name_bytes(), b.folded()), (17, 0));
    // exactly the room left is still accepted
    b.record(&ev(2_000, 1, 1, "proc", Some("C:\\0123456780"), 2));
    assert_eq!((b.name_bytes(), b.folded()), (30, 0));
    // one byte more folds
    b.record(&ev(2_000, 1, 1, "proc", Some("Z"), 2));
    assert_eq!(b.folded(), 1);
    assert_eq!(b.len(), 4);
    // taking releases the bytes again
    take_all(&mut b);
    assert_eq!(b.name_bytes(), 0);
}

#[test]
fn a_released_name_stays_while_another_row_uses_it() {
    let mut b = DeltaBuffer::new(DeltaLimits::default());
    b.record(&ev(1_000, 1, 1, "proc", Some("f"), 2));
    b.record(&ev(2_000, 1, 1, "proc", Some("g"), 2));
    assert_eq!(b.name_bytes(), 6);
    b.take(1, &mut |_| true);
    assert_eq!(b.name_bytes(), 5);
}

#[test]
fn too_long_names_become_other_and_are_never_cut() {
    let mut b = DeltaBuffer::new(DeltaLimits::default());
    let mut e = ev(
        1_000,
        0,
        1,
        &"p".repeat(MAX_PROCESS_BYTES),
        Some(&"f".repeat(MAX_PATH_BYTES)),
        2,
    );
    e.volume = Some(Arc::from("v".repeat(MAX_VOLUME_BYTES).as_str()));
    b.record(&e);
    let r = &take_all(&mut b)[0];
    assert_eq!(r.process.len(), MAX_PROCESS_BYTES);
    assert_eq!(r.file.as_ref().map(|f| f.len()), Some(MAX_PATH_BYTES));
    assert_eq!(r.volume.as_ref().map(|f| f.len()), Some(MAX_VOLUME_BYTES));
    e.process = Arc::from("p".repeat(MAX_PROCESS_BYTES + 1).as_str());
    e.file = Some(Arc::from("f".repeat(MAX_PATH_BYTES + 1).as_str()));
    e.volume = Some(Arc::from("v".repeat(MAX_VOLUME_BYTES + 1).as_str()));
    b.record(&e);
    let r = &take_all(&mut b)[0];
    assert_eq!((&*r.process, r.file.as_deref()), (OTHER, Some(OTHER)));
    assert_eq!(r.volume, None);
}

#[test]
fn rows_older_than_the_history_are_dropped_and_counted() {
    let mut b = DeltaBuffer::new(DeltaLimits {
        history_secs: 10,
        ..DeltaLimits::default()
    });
    b.record(&ev(100_000, 0, 1, "a", None, 2));
    b.record(&ev(101_000, 0, 1, "a", None, 2));
    b.record(&ev(109_000, 0, 1, "a", None, 2));
    assert_eq!((b.len(), b.dropped()), (3, 0));
    b.record(&ev(110_000, 0, 1, "a", None, 2));
    assert_eq!((b.len(), b.dropped()), (3, 1));
    // an event that is already too old is not stored; the boundary second is
    b.record(&ev(100_000, 0, 9, "late", None, 2));
    assert_eq!((b.len(), b.dropped()), (3, 2));
    b.record(&ev(101_000, 0, 9, "late", None, 2));
    assert_eq!((b.len(), b.dropped()), (4, 2));
    // idle disks: expiry by the clock
    b.expire(500);
    assert!(b.is_empty());
    assert_eq!((b.dropped(), b.name_bytes()), (6, 0));
}

#[test]
fn take_goes_oldest_first_and_stops_at_the_limit_or_the_first_refusal() {
    let mut b = DeltaBuffer::new(DeltaLimits::default());
    for s in [5u64, 3, 4, 1, 2] {
        b.record(&ev(s * 1000, 0, 1, "a", None, 2));
    }
    let secs = |r: Vec<DeltaRow>| r.iter().map(|r| r.sec).collect::<Vec<_>>();
    assert_eq!(secs(b.take(2, &mut |_| true)), vec![1, 2]);
    assert_eq!(secs(b.take(10, &mut |r| r.sec < 5)), vec![3, 4]);
    assert_eq!(b.len(), 1);
    assert_eq!(secs(b.take(0, &mut |_| true)), Vec::<u64>::new());
}

#[test]
fn a_first_row_that_does_not_fit_is_folded_so_take_always_progresses() {
    let mut b = DeltaBuffer::new(DeltaLimits::default());
    b.record(&ev(1_000, 0, 7, "huge.exe", Some("C:\\huge"), 4));
    b.record(&ev(2_000, 0, 7, "huge.exe", Some("C:\\huge"), 4));
    let mut seen = Vec::new();
    let rows = b.take(10, &mut |r| {
        seen.push(r.process.to_string());
        false
    });
    assert_eq!(rows.len(), 1);
    assert_eq!((&*rows[0].process, rows[0].pid), (OTHER, 0));
    assert_eq!(rows[0].file.as_deref(), Some(OTHER));
    assert_eq!(rows[0].volume, None);
    assert_eq!(rows[0].counters.bytes(), 4);
    assert_eq!(
        seen,
        vec!["huge.exe", OTHER, "huge.exe"],
        "told about the replacement, then asked about the next row"
    );
    assert_eq!((b.len(), b.folded()), (1, 1));
}

#[test]
fn the_name_limits_are_the_ones_of_the_wire() {
    assert_eq!(
        (MAX_VOLUME_BYTES, MAX_PROCESS_BYTES, MAX_PATH_BYTES),
        (260, 1024, 32_768)
    );
}

#[test]
fn rows_past_the_key_cap_with_different_files_share_one_other_row() {
    let mut b = DeltaBuffer::new(limits(1, 1 << 20, 10));
    b.record(&ev(1000, 0, 1, "a", Some("C:/kept"), 2));
    assert!(!b.is_empty());
    b.record(&ev(1000, 0, 2, "b", Some("C:/one"), 2));
    b.record(&ev(1000, 0, 3, "c", Some("C:/two"), 2));
    assert_eq!(b.len(), 2);
    let rows = take_all(&mut b);
    let other = rows.iter().find(|r| &*r.process == OTHER).unwrap();
    assert_eq!(other.file.as_deref(), Some(OTHER));
    assert_eq!(other.pid, 0);
    assert_eq!(other.counters.ops(), 2);
}

#[test]
fn equal_volume_names_are_stored_once_too() {
    let mut b = DeltaBuffer::new(DeltaLimits::default());
    // every event brings its own allocation of the volume name
    b.record(&ev(1000, 0, 1, "a", None, 2));
    b.record(&ev(2000, 0, 1, "a", None, 2));
    assert_eq!(b.name_bytes(), 3);
    let first = b.take(1, &mut |_| true);
    assert_eq!(b.name_bytes(), 3, "the other row still uses both names");
    let second = take_all(&mut b);
    assert!(Arc::ptr_eq(
        first[0].volume.as_ref().unwrap(),
        second[0].volume.as_ref().unwrap()
    ));
    assert_eq!(b.name_bytes(), 0);
}
