//! Who had a thread id or a process id at a given time (D111). Pure, no Windows.
//!
//! A disk event names the thread that issued the I/O and reaches the program up to a few seconds
//! later, when that thread, and its process, may be gone and their ids given to others. The kernel
//! thread and process events of the same trace say who had an id from when to when. Every time
//! here is the timestamp of an event (system time, 100 ns), never the time it arrived.

use std::collections::{BTreeSet, HashMap};

/// Class GUID of the classic `Thread` events.
pub const THREAD_GUID: &str = "3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c";
/// Class GUID of the classic `Process` events.
pub const PROCESS_GUID: &str = "3d6fa8d0-fe05-11d0-9dda-00c04fd7ba7c";
/// `EVENT_TRACE_FLAG_PROCESS` and `EVENT_TRACE_FLAG_THREAD`.
pub const EVENT_TRACE_FLAG_PROCESS: u32 = 0x0000_0001;
pub const EVENT_TRACE_FLAG_THREAD: u32 = 0x0000_0002;

/// Opcodes of both classes. The fourth documented one (DCEnd, 4) lists what still runs when the
/// session stops: nothing ended, so it is not read.
pub const OPCODE_START: u8 = 1;
pub const OPCODE_END: u8 = 2;
pub const OPCODE_RUNNING: u8 = 3;

/// How long an ended thread or process is remembered, in event time (30 s).
pub const KEEP_TICKS: i64 = 300_000_000;
/// Most thread lifetimes kept (a busy desktop runs a few thousand threads).
pub const THREAD_CAP: usize = 65_536;
/// Most process lifetimes kept.
pub const PROCESS_CAP: usize = 8_192;

/// `(process id, thread id)` of a `Thread_TypeGroup1` payload: its first two u32, in this order
/// since version 1 of the class (version 0 had them the other way round and is refused).
pub fn decode_thread(version: u8, payload: &[u8]) -> Option<(u32, u32)> {
    if version == 0 {
        return None;
    }
    let pid = u32::from_le_bytes(payload.get(0..4)?.try_into().ok()?);
    let tid = u32::from_le_bytes(payload.get(4..8)?.try_into().ok()?);
    Some((pid, tid))
}

/// What is known about an id at a time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum At<V> {
    /// It belonged to `value`; `ended` when that one has ended since it started.
    Known { value: V, ended: bool },
    /// The id changed hands and who had it then cannot be told: only holders that started later
    /// are known, or the events of a hand-over were lost. Whoever has the id now is not believed.
    Reused,
    /// Nothing is known.
    Unknown,
}

#[derive(Debug)]
struct Life<V> {
    /// `i64::MIN` when it was already running, or only its end was seen.
    from: i64,
    to: Option<i64>,
    value: V,
    /// Neither its end nor the start of the next holder was seen: `to` is only where the next
    /// one was first heard of, so who had the id before that is not known.
    lost: bool,
}

/// Bounded history of the holders of each id.
#[derive(Debug)]
pub struct Lifetimes<V> {
    /// The lives of each id, by start.
    by_id: HashMap<u32, Vec<Life<V>>>,
    /// `(end, id)` of the ended ones, earliest end first.
    ended: BTreeSet<(i64, u32)>,
    len: usize,
    cap: usize,
    /// The latest timestamp seen.
    newest: i64,
}

impl<V: Clone + PartialEq> Lifetimes<V> {
    pub fn new(cap: usize) -> Self {
        Self {
            by_id: HashMap::new(),
            ended: BTreeSet::new(),
            len: 0,
            cap: cap.max(1),
            newest: i64::MIN,
        }
    }

    /// Lives kept.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// `value` took `id` at `at`.
    pub fn start(&mut self, id: u32, at: i64, value: V) {
        self.advance(at);
        let lives = self.by_id.entry(id).or_default();
        let next = lives.partition_point(|l| l.from <= at);
        let until = lives.get(next).map(|l| l.from);
        let mut closed = None;
        if let Some(prev) = next.checked_sub(1).and_then(|i| lives.get_mut(i)) {
            if prev.value == value && prev.from == i64::MIN {
                // already told: listed as running, or its end came first
                if prev.to.is_none() {
                    return;
                }
                if prev.to.is_some_and(|to| to >= at) {
                    prev.from = at;
                    return;
                }
            }
            // an id has one holder at a time: an end that was lost is the start of the next
            if prev.to.is_none() {
                prev.to = Some(at);
                closed = Some(at);
            }
        }
        lives.insert(
            next,
            Life {
                from: at,
                to: until,
                value,
                lost: false,
            },
        );
        self.len = self.len.saturating_add(1);
        for to in [closed, until].into_iter().flatten() {
            self.ended.insert((to, id));
        }
        self.trim(id);
    }

    /// `value` holds `id` and did so before the trace listed it (the rundown at the start).
    pub fn running(&mut self, id: u32, at: i64, value: V) {
        self.advance(at);
        let lives = self.by_id.entry(id).or_default();
        let from = match lives.last() {
            None => i64::MIN,
            // its start or its end was seen already
            Some(last) if last.to.is_none() || last.value == value => return,
            Some(last) => last.to.unwrap_or(i64::MIN),
        };
        lives.push(Life {
            from,
            to: None,
            value,
            lost: false,
        });
        self.len = self.len.saturating_add(1);
        self.trim(id);
    }

    /// `value` gave `id` up at `at`. Its start need not have been seen.
    pub fn end(&mut self, id: u32, at: i64, value: V) {
        self.advance(at);
        let lives = self.by_id.entry(id).or_default();
        let next = lives.partition_point(|l| l.from <= at);
        let mut from = i64::MIN;
        if let Some(prev) = next.checked_sub(1).and_then(|i| lives.get_mut(i)) {
            if prev.value == value && prev.to.is_none() {
                prev.to = Some(at);
                self.ended.insert((at, id));
                return;
            }
            from = prev.to.unwrap_or(at);
            if prev.to.is_none() {
                // the holder we knew was replaced without either event, at an unknown time
                prev.to = Some(at);
                prev.lost = true;
                self.ended.insert((at, id));
            }
        }
        lives.insert(
            next,
            Life {
                from,
                to: Some(at),
                value,
                lost: false,
            },
        );
        self.len = self.len.saturating_add(1);
        self.ended.insert((at, id));
        self.trim(id);
    }

    /// Who had `id` at `at`. A transfer may complete after its thread ended, so an ended holder
    /// still answers for `KEEP_TICKS`.
    pub fn at(&self, id: u32, at: i64) -> At<V> {
        let Some(lives) = self.by_id.get(&id) else {
            return At::Unknown;
        };
        let after = lives.partition_point(|l| l.from <= at);
        let Some(life) = after.checked_sub(1).and_then(|i| lives.get(i)) else {
            return At::Reused;
        };
        if life.lost {
            return At::Reused;
        }
        if life.to.is_some_and(|to| at > to.saturating_add(KEEP_TICKS)) {
            return At::Unknown;
        }
        At::Known {
            value: life.value.clone(),
            ended: life.to.is_some(),
        }
    }

    /// Whether the last known holder of `id` had already ended at `at`. `at` still answers with
    /// it, but the start of a newer holder may have been lost.
    pub fn ended_before(&self, id: u32, at: i64) -> bool {
        self.by_id
            .get(&id)
            .and_then(|lives| lives.last())
            .is_some_and(|l| l.from <= at && l.to.is_some_and(|to| to < at))
    }

    /// Forget what ended more than `KEEP_TICKS` before the newest event.
    fn advance(&mut self, at: i64) {
        self.newest = self.newest.max(at);
        while self
            .ended
            .first()
            .is_some_and(|(to, _)| to.saturating_add(KEEP_TICKS) < self.newest)
        {
            self.drop_earliest_ended();
        }
    }

    /// Back to the cap after `added` got a life: the earliest ended go first; a table full of
    /// running ones (their ends were lost) starts over with `added` alone.
    fn trim(&mut self, added: u32) {
        while self.len > self.cap {
            if !self.drop_earliest_ended() {
                self.by_id.retain(|id, _| *id == added);
                self.len = self.by_id.values().map(Vec::len).sum();
                break;
            }
        }
    }

    fn drop_earliest_ended(&mut self) -> bool {
        let Some((to, id)) = self.ended.pop_first() else {
            return false;
        };
        if let Some(lives) = self.by_id.get_mut(&id) {
            let before = lives.len();
            lives.retain(|l| l.to != Some(to));
            self.len = self.len.saturating_sub(before.saturating_sub(lives.len()));
            if lives.is_empty() {
                self.by_id.remove(&id);
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: i64 = 10_000_000;

    fn known<V>(value: V, ended: bool) -> At<V> {
        At::Known { value, ended }
    }

    #[test]
    fn a_thread_payload_starts_with_the_process_then_the_thread() {
        let mut p = vec![0u8; 40];
        p[0..4].copy_from_slice(&700u32.to_le_bytes());
        p[4..8].copy_from_slice(&900u32.to_le_bytes());
        assert_eq!(decode_thread(3, &p), Some((700, 900)));
        assert_eq!(decode_thread(2, &p[..8]), Some((700, 900)));
        assert_eq!(decode_thread(3, &p[..7]), None);
        assert_eq!(decode_thread(0, &p), None, "version 0 had them swapped");
    }

    #[test]
    fn an_ended_holder_still_answers_for_a_while_by_event_time() {
        let mut t = Lifetimes::new(16);
        t.start(5, 10 * SEC, 100);
        assert_eq!(t.at(5, 11 * SEC), known(100, false));
        t.end(5, 20 * SEC, 100);
        // a transfer made while it ran, and one that completed just after it ended
        assert_eq!(t.at(5, 15 * SEC), known(100, true));
        assert_eq!(t.at(5, 20 * SEC + 1), known(100, true));
        assert_eq!(t.at(5, 20 * SEC + KEEP_TICKS + 1), At::Unknown);
        assert_eq!(t.at(5, 9 * SEC), At::Reused, "before it started");
        assert_eq!(t.at(6, 15 * SEC), At::Unknown);
        // forgotten only once events show that enough time has passed
        t.start(7, 20 * SEC + KEEP_TICKS, 1);
        assert_eq!(t.len(), 2);
        t.start(8, 20 * SEC + KEEP_TICKS + 1, 1);
        assert_eq!(t.at(5, 15 * SEC), At::Unknown);
        assert_eq!(t.len(), 2);
    }

    #[test]
    fn a_reused_id_gives_each_time_its_own_holder() {
        let mut t = Lifetimes::new(16);
        t.start(5, 10, 100);
        t.end(5, 20, 100);
        t.start(5, 30, 200);
        assert_eq!(t.at(5, 15), known(100, true));
        assert_eq!(t.at(5, 25), known(100, true), "completed after its end");
        assert_eq!(t.at(5, 31), known(200, false));
        // an end that was lost: the next start closes the one before
        t.start(5, 40, 300);
        assert_eq!(t.at(5, 35), known(200, true));
        assert_eq!(t.at(5, 41), known(300, false));
        // only the later holder is known: an earlier time is somebody else
        let mut t = Lifetimes::new(16);
        t.start(5, 30, 200);
        assert_eq!(t.at(5, 29), At::Reused);
    }

    #[test]
    fn an_end_alone_tells_who_had_the_id() {
        // a thread that already ran when the trace started and was not listed
        let mut t = Lifetimes::new(16);
        t.end(5, 100, 7);
        assert_eq!(t.at(5, 1), known(7, true));
        // after a known earlier holder, the unknown start is where that one ended
        let mut t = Lifetimes::new(16);
        t.start(5, 10, 1);
        t.end(5, 20, 1);
        t.end(5, 50, 2);
        assert_eq!(t.at(5, 15), known(1, true));
        assert_eq!(t.at(5, 40), known(2, true));
        // an end of another holder than the one running replaces it: when the id changed hands
        // is not known, so neither is who had it before that end
        let mut t = Lifetimes::new(16);
        t.start(5, 10, 1);
        t.end(5, 50, 2);
        assert_eq!(t.at(5, 60), known(2, true));
        assert_eq!(t.at(5, 40), At::Reused);
        assert_eq!(t.at(5, 11), At::Reused);
        let mut t = Lifetimes::new(16);
        t.running(5, 10, 1);
        t.end(5, 50, 2);
        assert_eq!(t.at(5, 40), At::Reused);
    }

    #[test]
    fn only_a_time_after_the_last_known_holder_ended_leaves_room_for_a_lost_start() {
        let mut t = Lifetimes::new(16);
        assert!(!t.ended_before(5, 15), "nothing known");
        t.start(5, 10, 1);
        assert!(!t.ended_before(5, 15), "running");
        t.end(5, 20, 1);
        assert!(!t.ended_before(5, 15), "made while it ran");
        assert!(!t.ended_before(5, 20));
        assert!(t.ended_before(5, 21));
        assert!(!t.ended_before(5, 9), "before it started");
        // a newer holder is known: whoever has the id now came after it
        t.start(5, 30, 2);
        assert!(!t.ended_before(5, 25));
    }

    #[test]
    fn events_out_of_order_are_placed_by_their_timestamps() {
        // the end is delivered before the start
        let mut t = Lifetimes::new(16);
        t.end(5, 50, 7);
        t.start(5, 40, 7);
        assert_eq!(t.len(), 1);
        assert_eq!(t.at(5, 45), known(7, true));
        assert_eq!(t.at(5, 39), At::Reused);
        // an older start delivered after a newer one does not take the id over
        let mut t = Lifetimes::new(16);
        t.start(5, 100, 2);
        t.start(5, 10, 1);
        assert_eq!(t.at(5, 50), known(1, true));
        assert_eq!(t.at(5, 101), known(2, false));
    }

    #[test]
    fn the_listing_of_running_ones_adds_only_what_is_not_known() {
        let mut t = Lifetimes::new(16);
        t.running(5, 100, 7);
        assert_eq!(t.at(5, 1), known(7, false), "before it was listed");
        // listed after its own start: the start keeps its time
        t.start(6, 50, 8);
        t.running(6, 100, 8);
        assert_eq!(t.at(6, 49), At::Reused);
        // listed after its end: it stays ended
        t.end(9, 90, 3);
        t.running(9, 100, 3);
        assert_eq!(t.at(9, 100), known(3, true));
        assert_eq!(t.len(), 3);
        // the rundown and then a start of the same one is one life
        t.start(5, 101, 7);
        assert_eq!(t.len(), 3);
    }

    #[test]
    fn the_table_is_bounded_dropping_the_ended_first() {
        let mut t = Lifetimes::new(3);
        t.start(1, 1, 1);
        t.start(2, 2, 2);
        t.start(3, 3, 3);
        t.end(2, 4, 2);
        t.start(4, 5, 4);
        assert_eq!(t.len(), 3);
        assert_eq!(t.at(2, 3), At::Unknown, "the ended one made room");
        assert_eq!(t.at(1, 5), known(1, false));
        // nothing ended to drop: start over rather than grow
        t.start(5, 6, 5);
        assert!(t.len() <= 3);
        assert_eq!(t.at(5, 6), known(5, false));
        for i in 0..1_000 {
            t.start(i, i64::from(i) + 10, i);
            t.end(i, i64::from(i) + 10, i);
        }
        assert!(t.len() <= 3);
        assert!(t.by_id.len() <= 3 && t.ended.len() <= 3);
    }
}
