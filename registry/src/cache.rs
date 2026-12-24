//! A small byte-weighted cache that evicts the least recently used entry.
use std::{
    collections::HashMap,
    hash::Hash,
    sync::{Arc, Mutex, MutexGuard},
};

struct Entry<V> {
    value: Arc<V>,
    weight: usize,
    used: u64,
}

struct State<K, V> {
    entries: HashMap<K, Entry<V>>,
    weight: usize,
    clock: u64,
}

pub(crate) struct Cache<K, V> {
    state: Mutex<State<K, V>>,
    budget: usize,
}

impl<K: Clone + Eq + Hash, V> Cache<K, V> {
    pub fn new(budget: usize) -> Self {
        Self {
            state: Mutex::new(State {
                entries: HashMap::new(),
                weight: 0,
                clock: 0,
            }),
            budget,
        }
    }

    fn state(&self) -> MutexGuard<'_, State<K, V>> {
        // Every update leaves the state consistent, so poisoning is harmless.
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn get(&self, key: &K) -> Option<Arc<V>> {
        let mut state = self.state();
        state.clock += 1;
        let clock = state.clock;
        let entry = state.entries.get_mut(key)?;
        entry.used = clock;
        Some(entry.value.clone())
    }

    pub fn insert(&self, key: K, value: Arc<V>, weight: usize) {
        if weight > self.budget {
            return;
        }
        let mut state = self.state();
        state.clock += 1;
        let used = state.clock;
        let entry = Entry {
            value,
            weight,
            used,
        };
        state.weight += weight;
        if let Some(old) = state.entries.insert(key, entry) {
            state.weight -= old.weight;
        }
        while state.weight > self.budget {
            let oldest = state
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.used)
                .map(|(key, _)| key.clone())
                .expect("a weighted cache has entries");
            if let Some(old) = state.entries.remove(&oldest) {
                state.weight -= old.weight;
            }
        }
    }

    pub fn clear(&self) {
        let mut state = self.state();
        state.entries.clear();
        state.weight = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evicts_the_least_recently_used_entry_within_the_budget() {
        let cache = Cache::new(10);
        for key in 0..3 {
            cache.insert(key, Arc::new(key), 4);
            assert!(cache.get(&0).is_some() || key == 0);
        }
        assert!(cache.get(&0).is_some());
        assert!(cache.get(&1).is_none());
        assert!(cache.get(&2).is_some());
        cache.insert(2, Arc::new(9), 5);
        assert_eq!(*cache.get(&2).unwrap(), 9);
        assert_eq!(cache.state().weight, 9);
        cache.insert(3, Arc::new(3), 11);
        assert!(cache.get(&3).is_none());
        cache.clear();
        assert!(cache.get(&2).is_none());
    }
}
