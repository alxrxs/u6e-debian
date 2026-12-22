//! Maps that keep what was heard of last. They are ordered by key, so that
//! what goes, and whatever is made of the rest, is the same in every run.

use std::collections::BTreeMap;

/// Makes room in `map`, which holds at most `max`, for an entry of `key`:
/// the one heard of longest ago (its `at` the least) goes for a new one.
pub fn make_room<K: Ord + Clone, V, T: Ord>(
    map: &mut BTreeMap<K, V>,
    key: &K,
    max: usize,
    at: impl Fn(&V) -> T,
) {
    if map.contains_key(key) || map.len() < max {
        return;
    }
    let oldest = map.iter().min_by_key(|(_, v)| at(v));
    if let Some(k) = oldest.map(|(k, _)| k.clone()) {
        map.remove(&k);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_oldest_goes_for_a_new_one_alone() {
        let mut m = BTreeMap::from([(3, 10), (1, 20), (2, 10)]);
        make_room(&mut m, &4, 4, |t| *t);
        make_room(&mut m, &1, 3, |t| *t);
        assert_eq!(m.len(), 3);
        // Of two as old, the first by key.
        make_room(&mut m, &4, 3, |t| *t);
        assert_eq!(m, BTreeMap::from([(1, 20), (3, 10)]));
    }
}
