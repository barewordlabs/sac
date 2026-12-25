//! Correctly hashed graphs with wrong contents, read in every way.
#[path = "support/graph.rs"]
mod graph;

#[test]
fn the_undamaged_graph_is_valid() {
    let (_, damaged) = graph::build(&[]);
    assert!(!damaged && graph::check(&[]));
}

#[test]
fn damaged_graphs_are_refused_or_hold_together() {
    let mut state = 1u64;
    let (mut accepted, mut refused) = (0, 0);
    for _ in 0..if cfg!(debug_assertions) {
        6_000
    } else {
        60_000
    } {
        let input: Vec<u8> = (0..48)
            .map(|_| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 40) as u8
            })
            .collect();
        match graph::check(&input) {
            true => accepted += 1,
            false => refused += 1,
        }
    }
    // Both happen often, so neither side of the check is empty.
    assert!(accepted > 1_000 && refused > 2_000, "{accepted} {refused}");
}
