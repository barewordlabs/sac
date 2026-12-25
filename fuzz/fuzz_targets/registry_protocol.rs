#![no_main]
//! Exercise what a registry and its clients parse from people and from peers.
use libfuzzer_sys::fuzz_target;
use sac_registry::fuzzing::{check_trust, parse_protocol};

fuzz_target!(|data: &[u8]| {
    if data.len() <= 64 * 1024 {
        parse_protocol(data);
        check_trust(data);
    }
});
