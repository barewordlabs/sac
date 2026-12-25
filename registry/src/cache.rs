//! A byte-weighted LRU cache with O(1) lookup, insertion, and eviction.
use std::{
    collections::HashMap,
    hash::Hash,
    sync::{Arc, Mutex, MutexGuard},
};

struct Node<K, V> {
    key: K,
    value: Arc<V>,
    weight: usize,
    prev: Option<usize>,
    next: Option<usize>,
}

struct State<K, V> {
    index: HashMap<K, usize>,
    nodes: Vec<Option<Node<K, V>>>,
    free: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    weight: usize,
}

impl<K: Clone + Eq + Hash, V> State<K, V> {
    fn detach(&mut self, slot: usize) {
        let (prev, next) = {
            let node = self.nodes[slot].as_mut().expect("attached node");
            (node.prev.take(), node.next.take())
        };
        match prev {
            Some(p) => self.nodes[p].as_mut().expect("prev node").next = next,
            None => self.head = next,
        }
        match next {
            Some(n) => self.nodes[n].as_mut().expect("next node").prev = prev,
            None => self.tail = prev,
        }
    }

    fn push_head(&mut self, slot: usize) {
        let old_head = self.head;
        {
            let node = self.nodes[slot].as_mut().expect("node to push");
            node.prev = None;
            node.next = old_head;
        }
        if let Some(h) = old_head {
            self.nodes[h].as_mut().expect("old head").prev = Some(slot);
        } else {
            self.tail = Some(slot);
        }
        self.head = Some(slot);
    }

    fn move_to_head(&mut self, slot: usize) {
        if self.head == Some(slot) {
            return;
        }
        self.detach(slot);
        self.push_head(slot);
    }

    fn evict_tail(&mut self) -> bool {
        let Some(slot) = self.tail else {
            return false;
        };
        self.detach(slot);
        let node = self.nodes[slot].take().expect("tail node");
        self.index.remove(&node.key);
        self.weight -= node.weight;
        self.free.push(slot);
        true
    }
}

pub(crate) struct Cache<K, V> {
    state: Mutex<State<K, V>>,
    budget: usize,
}

impl<K: Clone + Eq + Hash, V> Cache<K, V> {
    pub fn new(budget: usize) -> Self {
        Self {
            state: Mutex::new(State {
                index: HashMap::new(),
                nodes: Vec::new(),
                free: Vec::new(),
                head: None,
                tail: None,
                weight: 0,
            }),
            budget,
        }
    }

    pub fn budget(&self) -> usize {
        self.budget
    }

    fn state(&self) -> MutexGuard<'_, State<K, V>> {
        // Every update leaves the state consistent, so poisoning is harmless.
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn get(&self, key: &K) -> Option<Arc<V>> {
        let mut state = self.state();
        let slot = *state.index.get(key)?;
        state.move_to_head(slot);
        Some(
            state.nodes[slot]
                .as_ref()
                .expect("indexed node")
                .value
                .clone(),
        )
    }

    pub fn insert(&self, key: K, value: Arc<V>, weight: usize) {
        // Charge at least 1 unit per entry so zero-weight entries cannot grow
        // the map without bound.
        let charged = weight.max(1);
        if charged > self.budget {
            return;
        }
        let mut state = self.state();
        if let Some(&slot) = state.index.get(&key) {
            let old_weight = {
                let node = state.nodes[slot].as_mut().expect("existing node");
                node.value = value;
                std::mem::replace(&mut node.weight, charged)
            };
            state.weight = state.weight - old_weight + charged;
            state.move_to_head(slot);
        } else {
            // Evict before adding so `state.weight + charged` never overflows.
            while state.weight > self.budget - charged {
                if !state.evict_tail() {
                    break;
                }
            }
            let node = Node {
                key: key.clone(),
                value,
                weight: charged,
                prev: None,
                next: None,
            };
            let slot = match state.free.pop() {
                Some(slot) => {
                    state.nodes[slot] = Some(node);
                    slot
                }
                None => {
                    let slot = state.nodes.len();
                    state.nodes.push(Some(node));
                    slot
                }
            };
            state.index.insert(key, slot);
            state.push_head(slot);
            state.weight += charged;
        }
        while state.weight > self.budget {
            if !state.evict_tail() {
                break;
            }
        }
    }

    pub fn clear(&self) {
        let mut state = self.state();
        state.index.clear();
        state.nodes.clear();
        state.free.clear();
        state.head = None;
        state.tail = None;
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

    #[test]
    fn zero_weight_entries_cannot_grow_unbounded_and_bulk_eviction_is_exact() {
        let zero_budget = Cache::new(0);
        zero_budget.insert(1, Arc::new(1), 0);
        assert!(zero_budget.get(&1).is_none());

        let cache = Cache::new(64);
        for key in 0..500 {
            cache.insert(key, Arc::new(key), 0);
        }
        assert!(cache.state().index.len() <= 64);
        assert_eq!(cache.state().weight, 64);
        assert!(cache.get(&0).is_none());
        assert_eq!(*cache.get(&499).unwrap(), 499);
        // Single full-budget entry evicts all 64 small entries in O(K) without panic.
        cache.insert(999, Arc::new(999), 64);
        assert_eq!(cache.state().index.len(), 1);
        assert_eq!(*cache.get(&999).unwrap(), 999);
    }
}
