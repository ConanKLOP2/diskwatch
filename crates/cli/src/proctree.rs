//! Which processes belong to a command started by `diskwatch run` (D72), and whether an I/O
//! event is theirs. Pure: it is told when members start and exit (by the job object that
//! contains them) and asked about events by process id and time.
//!
//! Process ids are reused by Windows, so an id alone proves nothing: each member has a lifetime,
//! and an event counts only when its time falls inside a lifetime of its id.

use std::collections::HashMap;

/// An event can carry a time this much after its process exited: events are stamped when ETW
/// delivers them, and buffers are flushed about once a second.
pub const LATE_MS: u64 = 3_000;
/// An event can carry a time this much before the start was recorded: the start is stamped when
/// the notification is read.
pub const EARLY_MS: u64 = 500;
/// Lifetimes remembered at most; later processes are counted in `untracked`.
pub const MAX_LIFETIMES: usize = 100_000;

/// A change in the membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Started(u32),
    Exited(u32),
}

#[derive(Debug, Clone, Copy)]
struct Life {
    start_ms: u64,
    end_ms: Option<u64>,
}

#[derive(Debug)]
pub struct ProcessTree {
    /// Never a member (diskwatch itself shares the job with its child).
    exclude: u32,
    lives: HashMap<u32, Vec<Life>>,
    count: usize,
    cap: usize,
    untracked: u64,
}

impl ProcessTree {
    pub fn new(exclude: u32) -> Self {
        Self::with_cap(exclude, MAX_LIFETIMES)
    }

    pub fn with_cap(exclude: u32, cap: usize) -> Self {
        Self {
            exclude,
            lives: HashMap::new(),
            count: 0,
            cap,
            untracked: 0,
        }
    }

    pub fn apply(&mut self, change: Change, at_ms: u64) {
        match change {
            Change::Started(pid) => self.started(pid, at_ms),
            Change::Exited(pid) => self.exited(pid, at_ms),
        }
    }

    /// A member started. Starting an id that is still running changes nothing (the same start
    /// can be reported twice: by the caller that spawned it and by the job).
    pub fn started(&mut self, pid: u32, at_ms: u64) {
        // 0 and 4 are the idle and system pseudo processes: never somebody's child.
        if pid == self.exclude || pid == 0 || pid == 4 {
            return;
        }
        if self.is_running(pid) {
            return;
        }
        if self.count >= self.cap {
            self.untracked = self.untracked.saturating_add(1);
            return;
        }
        self.count = self.count.saturating_add(1);
        self.lives.entry(pid).or_default().push(Life {
            start_ms: at_ms,
            end_ms: None,
        });
    }

    /// Whether `pid` ever was a member.
    pub fn knows(&self, pid: u32) -> bool {
        self.lives.contains_key(&pid)
    }

    pub fn exited(&mut self, pid: u32, at_ms: u64) {
        if let Some(life) = self
            .lives
            .get_mut(&pid)
            .and_then(|l| l.last_mut())
            .filter(|l| l.end_ms.is_none())
        {
            life.end_ms = Some(at_ms);
        }
    }

    pub fn is_running(&self, pid: u32) -> bool {
        self.lives
            .get(&pid)
            .and_then(|l| l.last())
            .is_some_and(|l| l.end_ms.is_none())
    }

    /// Whether an event of `pid` stamped `ts_ms` belongs to a member.
    pub fn owns(&self, pid: u32, ts_ms: u64) -> bool {
        self.lives.get(&pid).is_some_and(|lives| {
            lives.iter().any(|l| {
                ts_ms >= l.start_ms.saturating_sub(EARLY_MS)
                    && l.end_ms.is_none_or(|e| ts_ms <= e.saturating_add(LATE_MS))
            })
        })
    }

    /// Members seen (an id reused by a later member counts again).
    pub fn seen(&self) -> usize {
        self.count
    }

    /// Members not known to have exited.
    pub fn running(&self) -> usize {
        self.lives
            .values()
            .filter(|l| l.last().is_some_and(|l| l.end_ms.is_none()))
            .count()
    }

    /// Processes beyond the cap, whose I/O is not counted.
    pub fn untracked(&self) -> u64 {
        self.untracked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_members_own_events() {
        let mut t = ProcessTree::new(99);
        t.started(10, 10_000);
        assert!(t.owns(10, 10_000));
        assert!(t.owns(10, 999_000), "still running");
        assert!(!t.owns(11, 10_000), "unrelated process");
        assert_eq!((t.seen(), t.running()), (1, 1));
    }

    #[test]
    fn the_runner_itself_and_the_system_processes_never_join() {
        let mut t = ProcessTree::new(99);
        for pid in [99, 0, 4] {
            t.apply(Change::Started(pid), 1_000);
            assert!(!t.owns(pid, 1_000), "{pid}");
        }
        assert_eq!(t.seen(), 0);
    }

    #[test]
    fn late_delivery_is_accepted_only_for_a_short_while_after_the_exit() {
        let mut t = ProcessTree::new(0);
        t.apply(Change::Started(10), 10_000);
        t.apply(Change::Exited(10), 20_000);
        assert!(t.owns(10, 20_000 + LATE_MS));
        assert!(!t.owns(10, 20_001 + LATE_MS), "a reused id is a stranger");
        assert!(t.owns(10, 10_000 - EARLY_MS));
        assert!(!t.owns(10, 9_999 - EARLY_MS), "an earlier owner of the id");
        assert_eq!((t.seen(), t.running()), (1, 0));
    }

    #[test]
    fn a_reused_id_has_two_lifetimes_with_a_gap_between() {
        let mut t = ProcessTree::new(0);
        t.started(10, 10_000);
        t.exited(10, 11_000);
        // much later the id belongs to a new member
        t.started(10, 100_000);
        assert!(t.owns(10, 10_500));
        assert!(t.owns(10, 100_000));
        assert!(
            !t.owns(10, 50_000),
            "in between it was somebody else's process"
        );
        t.exited(10, 101_000);
        assert!(!t.owns(10, 200_000));
        assert_eq!(t.seen(), 2);
    }

    #[test]
    fn repeated_and_unknown_notifications_are_harmless() {
        let mut t = ProcessTree::new(0);
        t.exited(7, 1_000); // never started
        assert!(!t.owns(7, 1_000));
        t.started(7, 2_000);
        t.started(7, 50_000); // reported twice: the first start stands
        assert!(t.owns(7, 2_000));
        assert_eq!(t.seen(), 1);
        t.exited(7, 60_000);
        t.exited(7, 90_000); // the second exit must not stretch the lifetime
        assert!(!t.owns(7, 80_000));
    }

    #[test]
    fn extreme_times_do_not_overflow() {
        let mut t = ProcessTree::new(0);
        t.started(7, 0);
        assert!(t.owns(7, 0));
        t.exited(7, u64::MAX);
        assert!(t.owns(7, u64::MAX));
    }

    #[test]
    fn lifetimes_are_capped_and_the_rest_counted() {
        let mut t = ProcessTree::with_cap(0, 2);
        for pid in 10..15 {
            t.started(pid, 1_000);
        }
        assert_eq!((t.seen(), t.untracked()), (2, 3));
        assert!(t.owns(11, 1_000) && !t.owns(12, 1_000));
    }

    #[test]
    fn only_processes_that_were_members_are_known() {
        let mut t = ProcessTree::new(1);
        assert!(!t.knows(10));
        t.started(10, 0);
        t.exited(10, 5);
        assert!(t.knows(10) && !t.knows(11));
    }
}
