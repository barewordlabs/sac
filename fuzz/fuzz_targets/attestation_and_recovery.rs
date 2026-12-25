#![no_main]
//! Exercise COSE Sign1 attestation parsing, catalogue assessment, and both
//! sidecar and embedded recovery record admission under strict bounds.
use libfuzzer_sys::fuzz_target;
use sac::recovery::{self, RecoveryLimits};
use sac::v1::attestation::{assess_catalogue, parse_cose_sign1};
use sac::{ObjectStore, PositionalStore};
use std::io::Cursor;
use std::time::Duration;

fuzz_target!(|data: &[u8]| {
    if data.len() > 2 * 1024 * 1024 {
        return;
    }

    // Exercise standalone COSE Sign1 parser and strict Ed25519 verifier.
    if let Ok(att) = parse_cose_sign1(data) {
        let _ = att.signature_input();
        let _ = att.verify_ed25519(&[1u8; 32]);
    }

    let limits = RecoveryLimits {
        max_source_bytes: 2 << 20,
        max_record_bytes: 2 << 20,
        max_output_bytes: 2 << 20,
        max_memory_bytes: 8 << 20,
        max_stripes: 64,
        max_duration: Duration::from_millis(50),
    };

    // Exercise sidecar recovery header inspection and bounded repair.
    let mut rec_cursor = Cursor::new(data);
    let _ = recovery::inspect(&mut rec_cursor, &limits);
    if data.len() >= 2 {
        let mid = data.len() / 2;
        let mut src = Cursor::new(&data[..mid]);
        let mut rec = Cursor::new(&data[mid..]);
        let mut out = Vec::new();
        let _ = recovery::repair(&mut src, &mut rec, &mut out, &limits);
    }

    // Exercise embedded recovery discovery, inspection, and bounded repair.
    let mut embedded = Cursor::new(data);
    let _ = recovery::embedded::inspect(&mut embedded, &limits);
    let mut embedded_repair = Cursor::new(data);
    let mut embedded_out = Vec::new();
    let _ = recovery::embedded::repair(&mut embedded_repair, &mut embedded_out, &limits);

    // If `data` parses as a SAC1 container with an attestation catalogue,
    // exercise bounded catalogue assessment.
    if let Ok(store) = PositionalStore::open(data) {
        if let (Some(publication), Some(snapshot)) =
            (store.reader().publication, store.reader().snapshot())
        {
            if let Ok(commit) = store.get(publication.root) {
                for child in commit.children {
                    if let Ok(obj) = store.get(child) {
                        if obj.kind == 9 {
                            let _ = assess_catalogue(&obj, snapshot.hash);
                        }
                    }
                }
            }
        }
    }
});
