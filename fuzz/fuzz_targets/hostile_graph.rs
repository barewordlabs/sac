#![no_main]
//! Read correctly hashed graphs with wrong contents. The input decides what is
//! wrong, so unlike `read_sac1` this gets past every hash to the rules of the
//! core objects. `tests/sac1_hostile_graphs.rs` does the same with a generator.
use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/graph.rs"]
mod graph;

fuzz_target!(|data: &[u8]| {
    if data.len() <= 1024 {
        graph::check(data);
    }
});
