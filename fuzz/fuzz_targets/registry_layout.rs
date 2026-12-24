#![no_main]
//! Exercise the registry's archive splitting, restoration and record parsing.
use libfuzzer_sys::fuzz_target;
use sac_registry::fuzzing::{parse_records, restore_layout, split_archive};

fuzz_target!(|data: &[u8]| {
    if data.len() <= 4 * 1024 * 1024 {
        split_archive(data);
        restore_layout(data);
        parse_records(data);
    }
});
