//! Bounded tables from ETW file identifiers to NT paths.

use std::collections::HashMap;
use std::sync::Arc;

/// One bounded map kept in two generations: names that were set or used since the last turn, and
/// the ones from before it. When the young half is full it becomes the old half and the previous
/// old half is dropped, so a name in use survives for as long as it keeps being used (D87).
#[derive(Debug, Default)]
struct Aged {
    young: HashMap<u64, Arc<str>>,
    old: HashMap<u64, Arc<str>>,
}

impl Aged {
    /// Store `name`; true when older names had to be dropped for it.
    fn set(&mut self, id: u64, name: Arc<str>, half: usize) -> bool {
        let mut lost = false;
        self.old.remove(&id);
        if self.young.len() >= half && !self.young.contains_key(&id) {
            let full = std::mem::take(&mut self.young);
            lost = !std::mem::replace(&mut self.old, full).is_empty();
        }
        self.young.insert(id, name);
        lost
    }

    /// The name of `id` (an old one moves back among the young), and whether that move dropped
    /// older names.
    fn get(&mut self, id: u64, half: usize) -> (Option<Arc<str>>, bool) {
        if let Some(name) = self.young.get(&id) {
            return (Some(Arc::clone(name)), false);
        }
        let Some(name) = self.old.remove(&id) else {
            return (None, false);
        };
        let lost = self.set(id, Arc::clone(&name), half);
        (Some(name), lost)
    }

    fn remove(&mut self, id: u64) {
        self.young.remove(&id);
        self.old.remove(&id);
    }

    fn contains(&self, id: u64) -> bool {
        self.young.contains_key(&id) || self.old.contains_key(&id)
    }

    /// Add `name` only where there is room and no name yet; true when it was added.
    fn seed(&mut self, id: u64, name: Arc<str>, half: usize) -> bool {
        if self.contains(id) {
            return false;
        }
        if self.young.len() < half {
            self.young.insert(id, name);
        } else if self.old.len() < half {
            self.old.insert(id, name);
        } else {
            return false;
        }
        true
    }
}

/// Maps `FileKey` and `FileObject` to a path. Bounded: each table holds at most the cap, dropping
/// its least recently used half when it is full (counted in `evictions`), so memory stays fixed
/// under any load (D5, D87).
#[derive(Debug)]
pub struct NameTable {
    by_key: Aged,
    by_obj: Aged,
    /// Keys of operations that were named through their file object (D91). Only asked about,
    /// never used to name anything; dropping from it is not counted in `evictions`.
    keys_by_obj: Aged,
    /// Keys whose name ETW deleted and that no new name arrived for (D93). Bounded like the
    /// others; dropping from it is not counted in `evictions`.
    deleted: Aged,
    /// The part of `deleted` since the running rundown began: its list may still hold them.
    deleted_in_rundown: Aged,
    /// A marker of `deleted_in_rundown` was dropped: the running rundown's list cannot be
    /// checked any more, so nothing of it is taken (D98).
    rundown_overflowed: bool,
    half: usize,
    evictions: u64,
}

impl NameTable {
    pub fn new(cap: usize) -> Self {
        Self {
            by_key: Aged::default(),
            by_obj: Aged::default(),
            keys_by_obj: Aged::default(),
            deleted: Aged::default(),
            deleted_in_rundown: Aged::default(),
            rundown_overflowed: false,
            half: (cap / 2).max(1),
            evictions: 0,
        }
    }

    fn count(&mut self, lost: bool) {
        if lost {
            self.evictions = self.evictions.saturating_add(1);
        }
    }

    pub fn set_key(&mut self, key: u64, name: Arc<str>) {
        self.deleted.remove(key);
        self.deleted_in_rundown.remove(key);
        let lost = self.by_key.set(key, name, self.half);
        self.count(lost);
    }

    pub fn set_object(&mut self, obj: u64, name: Arc<str>) {
        let lost = self.by_obj.set(obj, name, self.half);
        self.count(lost);
    }

    /// A rundown is about to list the open files: it will know about every earlier deletion.
    pub fn begin_rundown(&mut self) {
        self.deleted_in_rundown = Aged::default();
        self.rundown_overflowed = false;
    }

    /// More keys were deleted since the rundown began than can be remembered (D98).
    pub fn rundown_overflowed(&self) -> bool {
        self.rundown_overflowed
    }

    /// `set_key` unless the key already has a name or its name was deleted while the rundown
    /// ran (its list may be older than that; after an overflow any key may have been), and never
    /// dropping anything (D81). True when the name was added.
    pub fn seed_key(&mut self, key: u64, name: Arc<str>) -> bool {
        if self.rundown_overflowed || self.deleted_in_rundown.contains(key) {
            return false;
        }
        self.deleted.remove(key);
        self.by_key.seed(key, name, self.half)
    }

    /// ETW deleted the name of `key`: the key no longer stands for that file (D93).
    pub fn delete_key(&mut self, key: u64) {
        if self.by_key.contains(key) || self.keys_by_obj.contains(key) {
            self.deleted.set(key, Arc::from(""), self.half);
        }
        self.by_key.remove(key);
        self.keys_by_obj.remove(key);
        self.rundown_overflowed |= self.deleted_in_rundown.set(key, Arc::from(""), self.half);
    }

    /// Whether `key` had a name that was deleted, and none arrived since.
    pub fn key_deleted(&self, key: u64) -> bool {
        self.deleted.contains(key)
    }

    /// File object first (exact open), then file key.
    pub fn lookup(&mut self, obj: u64, key: u64) -> Option<Arc<str>> {
        let (mut name, mut lost) = self.by_obj.get(obj, self.half);
        if let Some(name) = name.as_ref().filter(|_| key != 0) {
            self.keys_by_obj.set(key, Arc::clone(name), self.half);
        }
        if name.is_none() {
            (name, lost) = self.by_key.get(key, self.half);
        }
        self.count(lost);
        name
    }

    /// Whether an earlier operation with this file key was named through its file object.
    pub fn key_named_by_object(&self, key: u64) -> bool {
        self.keys_by_obj.contains(key)
    }

    pub fn evictions(&self) -> u64 {
        self.evictions
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_deleted_key_loses_its_name_until_a_new_one_arrives() {
        let mut t = NameTable::new(8);
        t.set_key(1, Arc::from("a"));
        t.set_object(9, Arc::from("open"));
        assert!(t.lookup(9, 2).is_some());
        t.delete_key(1);
        t.delete_key(2);
        assert_eq!(t.lookup(0, 1), None);
        assert!(t.key_deleted(1) && !t.key_named_by_object(2));
        // the list of a rundown that was running must not bring the name back
        t.seed_key(1, Arc::from("old"));
        assert_eq!(t.lookup(0, 1), None);
        // a later rundown lists what is open now: the key stands for a file again
        t.begin_rundown();
        t.seed_key(2, Arc::from("open now"));
        assert!(!t.key_deleted(2));
        assert_eq!(t.lookup(0, 2).as_deref(), Some("open now"));
        // the file object keeps its own name
        assert_eq!(t.lookup(9, 1).as_deref(), Some("open"));
        t.set_key(1, Arc::from("b"));
        assert!(!t.key_deleted(1));
        assert_eq!(t.lookup(0, 1).as_deref(), Some("b"));
    }

    #[test]
    fn deleting_a_key_that_held_no_name_takes_none_away() {
        let mut t = NameTable::new(8);
        t.delete_key(3);
        assert!(!t.key_deleted(3));
        // a rundown that was running may still hold an older name for it
        t.seed_key(3, Arc::from("old"));
        assert_eq!(t.lookup(0, 3), None);
    }

    #[test]
    fn a_rundown_with_more_deletions_than_can_be_remembered_names_nothing() {
        let mut t = NameTable::new(8);
        t.set_key(1, Arc::from("a"));
        t.begin_rundown();
        t.delete_key(1);
        for key in 100..108 {
            t.delete_key(key);
        }
        // the marker of key 1 is gone: nothing in this list can be trusted any more
        t.seed_key(1, Arc::from("a"));
        t.seed_key(2, Arc::from("open"));
        assert_eq!(t.lookup(0, 1), None);
        assert_eq!(t.lookup(0, 2), None);
        // the next rundown lists what is open then
        t.begin_rundown();
        t.seed_key(2, Arc::from("open"));
        assert_eq!(t.lookup(0, 2).as_deref(), Some("open"));
    }

    #[test]
    fn a_rundown_whose_deletions_all_fit_is_still_applied() {
        let mut t = NameTable::new(8);
        t.begin_rundown();
        // as many as the two halves hold, the last one twice
        for key in (100..108).chain([107]) {
            t.delete_key(key);
        }
        t.seed_key(100, Arc::from("old"));
        t.seed_key(2, Arc::from("open"));
        assert_eq!(t.lookup(0, 100), None);
        assert_eq!(t.lookup(0, 2).as_deref(), Some("open"));
    }

    #[test]
    fn object_wins_over_key_and_falls_back() {
        let mut t = NameTable::new(10);
        t.set_key(1, Arc::from("k"));
        assert_eq!(t.lookup(9, 1).as_deref(), Some("k"));
        t.set_object(9, Arc::from("o"));
        assert_eq!(t.lookup(9, 1).as_deref(), Some("o"));
        assert_eq!(t.lookup(8, 2), None);
    }

    #[test]
    fn seeded_names_never_replace_traced_ones_or_clear_the_table() {
        let mut t = NameTable::new(2);
        t.set_key(1, Arc::from("traced"));
        t.seed_key(1, Arc::from("old"));
        t.seed_key(2, Arc::from("seeded"));
        t.seed_key(3, Arc::from("over the cap"));
        assert_eq!(t.lookup(0, 1).as_deref(), Some("traced"));
        assert_eq!(t.lookup(0, 2).as_deref(), Some("seeded"));
        assert_eq!(t.lookup(0, 3), None);
        assert_eq!(t.evictions(), 0);
    }

    #[test]
    fn seeding_tells_whether_the_name_was_added() {
        let mut t = NameTable::new(4);
        t.set_key(1, Arc::from("traced"));
        assert!(!t.seed_key(1, Arc::from("old")), "already named");
        // one in each half, then there is no room
        assert!(t.seed_key(2, Arc::from("a")));
        assert!(t.seed_key(3, Arc::from("b")));
        assert!(t.seed_key(4, Arc::from("c")));
        assert!(!t.seed_key(5, Arc::from("over the cap")));
        t.begin_rundown();
        t.delete_key(2);
        assert!(!t.seed_key(2, Arc::from("a")), "deleted during the rundown");
        for key in 100..105 {
            t.delete_key(key);
        }
        assert!(t.rundown_overflowed());
        assert!(!t.seed_key(6, Arc::from("open")), "list refused");
    }

    #[test]
    fn full_object_table_is_cleared_and_counted() {
        let mut t = NameTable::new(2);
        t.set_object(1, Arc::from("a"));
        t.set_object(2, Arc::from("b"));
        t.set_object(2, Arc::from("b2")); // update of an existing key: no eviction
        assert_eq!(t.evictions(), 0);
        assert_eq!(t.lookup(2, 0).as_deref(), Some("b2"));
        t.set_object(3, Arc::from("c"));
        assert_eq!(t.evictions(), 1);
        assert_eq!(t.lookup(1, 0), None);
        assert_eq!(t.lookup(3, 0).as_deref(), Some("c"));
    }

    #[test]
    fn full_table_is_cleared_and_counted() {
        let mut t = NameTable::new(2);
        t.set_key(1, Arc::from("a"));
        t.set_key(2, Arc::from("b"));
        t.set_key(2, Arc::from("b2")); // update, no eviction
        assert_eq!(t.evictions(), 0);
        t.set_key(3, Arc::from("c"));
        assert_eq!(t.evictions(), 1);
        assert_eq!(t.lookup(0, 1), None);
        assert_eq!(t.lookup(0, 3).as_deref(), Some("c"));
    }

    #[test]
    fn a_name_in_use_outlives_any_number_of_new_ones() {
        let mut t = NameTable::new(4);
        t.seed_key(1, Arc::from("open for hours"));
        t.set_key(2, Arc::from("idle"));
        for key in 100..200 {
            t.set_key(key, Arc::from("passing"));
            assert_eq!(t.lookup(0, 1).as_deref(), Some("open for hours"), "{key}");
        }
        assert_eq!(t.lookup(0, 2), None, "an unused name is dropped");
        assert!(t.evictions() > 0);
        assert!(t.by_key.young.len() + t.by_key.old.len() <= 4);
    }

    #[test]
    fn a_new_name_replaces_the_one_in_the_old_half() {
        let mut t = NameTable::new(2);
        t.set_key(1, Arc::from("before"));
        t.set_key(2, Arc::from("other"));
        t.set_key(1, Arc::from("after"));
        assert_eq!(t.lookup(0, 1).as_deref(), Some("after"));
    }
}
