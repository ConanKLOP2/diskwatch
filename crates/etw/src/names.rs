//! Bounded tables from ETW file identifiers to NT paths.

use std::collections::HashMap;
use std::sync::Arc;

/// Maps `FileKey` and `FileObject` to a path. Bounded: when a table is full it is
/// cleared (counted in `evictions`), so memory stays fixed under any load (D5).
#[derive(Debug)]
pub struct NameTable {
    by_key: HashMap<u64, Arc<str>>,
    by_obj: HashMap<u64, Arc<str>>,
    cap: usize,
    evictions: u64,
}

impl NameTable {
    pub fn new(cap: usize) -> Self {
        Self {
            by_key: HashMap::new(),
            by_obj: HashMap::new(),
            cap: cap.max(1),
            evictions: 0,
        }
    }

    pub fn set_key(&mut self, key: u64, name: Arc<str>) {
        if self.by_key.len() >= self.cap && !self.by_key.contains_key(&key) {
            self.by_key.clear();
            self.evictions = self.evictions.saturating_add(1);
        }
        self.by_key.insert(key, name);
    }

    pub fn set_object(&mut self, obj: u64, name: Arc<str>) {
        if self.by_obj.len() >= self.cap && !self.by_obj.contains_key(&obj) {
            self.by_obj.clear();
            self.evictions = self.evictions.saturating_add(1);
        }
        self.by_obj.insert(obj, name);
    }

    /// File object first (exact open), then file key.
    pub fn lookup(&self, obj: u64, key: u64) -> Option<Arc<str>> {
        self.by_obj
            .get(&obj)
            .or_else(|| self.by_key.get(&key))
            .cloned()
    }

    pub fn evictions(&self) -> u64 {
        self.evictions
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
