//! The bounded table behind the "cumulative" totals of the CLI and the GUI (D72, D73):
//! counters by name with a hard cap. When the cap is passed, the smallest quarter is folded into
//! the `<other>` key, so no byte is lost and the big users keep their names. Counters saturate.
//! Pure; nothing here is written anywhere.

use crate::Counters;
use std::collections::HashMap;
use std::hash::Hash;

#[derive(Clone, Debug)]
pub struct Capped<K> {
    map: HashMap<K, Counters>,
    cap: usize,
    other: K,
    merged: bool,
}

impl<K: Clone + Eq + Hash + Ord> Capped<K> {
    /// At most `cap` keys by name, plus `other`.
    pub fn new(cap: usize, other: K) -> Self {
        Self {
            map: HashMap::new(),
            cap,
            other,
            merged: false,
        }
    }

    pub fn cap(&self) -> usize {
        self.cap
    }

    /// Some names were folded into `other`: a row that came back can be lower than reality.
    pub fn merged(&self) -> bool {
        self.merged
    }

    pub fn contains(&self, key: &K) -> bool {
        self.map.contains_key(key)
    }

    /// Every entry, `other` included, in no particular order.
    pub fn iter(&self) -> impl Iterator<Item = (&K, &Counters)> {
        self.map.iter()
    }

    /// Names kept, the `other` entry not counted.
    fn named(&self) -> usize {
        self.map
            .len()
            .saturating_sub(usize::from(self.map.contains_key(&self.other)))
    }

    /// Let `add` change the counters of `key`; a new name past the cap then folds the smallest
    /// ones (possibly itself).
    pub fn add_with(&mut self, key: K, add: impl FnOnce(&mut Counters)) {
        let new = !self.map.contains_key(&key);
        add(self.map.entry(key).or_default());
        if new && self.named() > self.cap {
            self.fold();
        }
    }

    pub fn add(&mut self, key: K, c: &Counters) {
        self.add_with(key, |mine| mine.merge(c));
    }

    /// Keep the largest three quarters of the cap by name; the rest becomes `other`.
    fn fold(&mut self) {
        let keep = self.cap.saturating_sub(self.cap / 4);
        let mut named: Vec<(u64, u64, K)> = self
            .map
            .iter()
            .filter(|(k, _)| **k != self.other)
            .map(|(k, c)| (c.bytes(), c.ops(), k.clone()))
            .collect();
        named.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| a.2.cmp(&b.2))
        });
        let mut rest = Counters::default();
        for (_, _, k) in named.into_iter().skip(keep) {
            if let Some(c) = self.map.remove(&k) {
                rest.merge(&c);
                self.merged = true;
            }
        }
        self.map.entry(self.other.clone()).or_default().merge(&rest);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IoKind;

    const OTHER: u32 = 0;

    fn bytes(n: u64) -> Counters {
        let mut c = Counters::default();
        c.add(IoKind::Read, n);
        c
    }

    fn rows(t: &Capped<u32>) -> Vec<(u32, u64)> {
        let mut v: Vec<(u32, u64)> = t.iter().map(|(k, c)| (*k, c.bytes())).collect();
        v.sort_unstable();
        v
    }

    #[test]
    fn up_to_the_cap_every_name_is_kept() {
        let mut t = Capped::new(4, OTHER);
        for k in 1..=4 {
            t.add(k, &bytes(u64::from(k)));
        }
        t.add(2, &bytes(10));
        assert_eq!(rows(&t), vec![(1, 1), (2, 12), (3, 3), (4, 4)]);
        assert!(!t.merged());
        assert_eq!(t.cap(), 4);
        assert!(t.contains(&1) && !t.contains(&OTHER));
    }

    #[test]
    fn past_the_cap_the_smallest_quarter_is_folded_and_nothing_is_lost() {
        let mut t = Capped::new(4, OTHER);
        for (k, n) in [(1, 50), (2, 40), (3, 30), (4, 20), (5, 60)] {
            t.add(k, &bytes(n));
        }
        // three quarters of the cap stay by name, the late heavy one among them
        assert_eq!(rows(&t), vec![(OTHER, 50), (1, 50), (2, 40), (5, 60)]);
        assert!(t.merged());
        // `other` does not count against the cap
        t.add(6, &bytes(1));
        assert_eq!(t.iter().count(), 5);
        t.add(7, &bytes(1));
        assert_eq!(t.iter().count(), 4);
        assert_eq!(t.iter().map(|(_, c)| c.bytes()).sum::<u64>(), 202);
    }

    #[test]
    fn ties_go_by_operations_then_key_and_a_zero_cap_folds_everything() {
        let mut t = Capped::new(1, OTHER);
        t.add(2, &bytes(5));
        t.add(1, &bytes(5));
        assert_eq!(rows(&t), vec![(OTHER, 5), (1, 5)]);
        let mut t = Capped::new(1, OTHER);
        t.add(1, &bytes(5));
        let mut two = bytes(2);
        two.add(IoKind::Read, 3);
        t.add(2, &two);
        assert_eq!(rows(&t), vec![(OTHER, 5), (2, 5)]);
        let mut t = Capped::new(0, OTHER);
        t.add(1, &bytes(5));
        assert_eq!(rows(&t), vec![(OTHER, 5)]);
    }

    #[test]
    fn folding_saturates() {
        let mut t = Capped::new(0, OTHER);
        t.add(1, &bytes(u64::MAX));
        t.add(2, &bytes(u64::MAX));
        assert_eq!(rows(&t), vec![(OTHER, u64::MAX)]);
    }
}
