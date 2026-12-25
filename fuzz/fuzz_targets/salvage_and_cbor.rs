#![no_main]
//! Exercise canonical CBOR round-trip bijectivity and bounded salvage scanning.
use libfuzzer_sys::fuzz_target;
use sac::resources::{self, Limits};
use sac::{MemoryStore, cbor};
use std::time::Duration;

fuzz_target!(|data: &[u8]| {
    // Canonical deterministic CBOR bijectivity invariant:
    // any byte slice accepted by `cbor::decode` MUST re-encode byte-identically
    // and decode back to the exact same `Value`.
    if data.len() <= 32 * 1024 {
        if let Ok(value) = cbor::decode(data) {
            let reencoded = value
                .encode()
                .expect("decoded canonical CBOR value must re-encode within bounds");
            assert_eq!(
                reencoded.as_slice(),
                data,
                "canonical CBOR decode/encode must be byte-identical"
            );
            let reparsed = cbor::decode(&reencoded)
                .expect("re-encoded canonical CBOR must decode");
            assert_eq!(reparsed, value);
        }
    }

    if data.len() > 512 * 1024 {
        return;
    }
    let limits = Limits {
        max_entries: 512,
        max_frames: 1024,
        max_edges: 4096,
        max_source_bytes: 2 << 20,
        max_decoded_bytes: 4 << 20,
        max_memory_bytes: 8 << 20,
        max_temp_bytes: 2 << 20,
        max_elapsed: Duration::from_millis(50),
        ..Limits::default()
    };
    let mut destination = MemoryStore::sealed();
    let _ = resources::salvage(&data, None, &mut destination, limits);
});
