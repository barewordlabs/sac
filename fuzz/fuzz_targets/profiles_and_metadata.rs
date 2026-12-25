#![no_main]
//! Exercise built-in profile validators, metadata, indexed tables and live maps
//! on arbitrary bytes under tight finite budgets.
use libfuzzer_sys::fuzz_target;
use sac::indexed_table::{IndexedTable, IndexedTableValidator, StoreIndexedTable};
use sac::profiles::{ProfileValidator, SnapshotProfiles};
use sac::recovery::embedded::RecoveryValidator;
use sac::resources::Limits;
use sac::resources::live_map::LiveMapValidator;
use sac::v1::metadata::{MetadataReader, MetadataValidator};
use sac::v1::native::{MemtableV1Validator, MemtableValidator};
use sac::{LiveMap, PositionalStore};
use std::time::Duration;

fuzz_target!(|data: &[u8]| {
    if data.len() > 2 * 1024 * 1024 {
        return;
    }
    let Ok(store) = PositionalStore::open(data) else {
        return;
    };
    let Some(snapshot) = store.reader().snapshot() else {
        return;
    };
    let limits = Limits {
        max_entries: 1024,
        max_frames: 2048,
        max_edges: 8192,
        max_source_bytes: 8 << 20,
        max_decoded_bytes: 8 << 20,
        max_memory_bytes: 16 << 20,
        max_temp_bytes: 4 << 20,
        max_elapsed: Duration::from_millis(50),
        ..Limits::default()
    };

    if let Ok(profiles) = SnapshotProfiles::discover(&store, snapshot, &limits) {
        let validators: [&dyn ProfileValidator<PositionalStore<&[u8]>>; 6] = [
            &MetadataValidator,
            &IndexedTableValidator,
            &LiveMapValidator,
            &RecoveryValidator,
            &MemtableValidator,
            &MemtableV1Validator,
        ];
        let _ = profiles.validate(&store, &validators, &limits);
    }

    if let Ok(Some(metadata)) = MetadataReader::open(&store, snapshot, limits.clone()) {
        let _ = metadata.get("example.key");
        let _ = metadata.verify();
    }

    if let Ok(Some(table)) = IndexedTable::open(&store, &limits) {
        let _ = table.visit(&[0, 1, 7, 1024, u32::MAX], &limits, |_, _| Ok(()));
        let _ = table.prepare(&limits);
    }
    if let Ok(Some(table)) = StoreIndexedTable::open(&store, snapshot, &limits) {
        let _ = table.visit(&[0, 1, 7, 1024, u32::MAX], &limits, |_, _| Ok(()));
        let _ = table.prepare(&limits);
    }

    if let Ok(map) = LiveMap::open(&store, snapshot) {
        if let Ok(reader) = map.reader(&store) {
            let _ = reader.get(b"key");
            let _ = reader.len();
            let mut count = 0usize;
            let _ = reader.visit_keys(&mut |_, _| {
                count += 1;
                if count >= 64 {
                    return Err(sac::Error::Limit("fuzz visit cap"));
                }
                Ok(())
            });
        }
    }
});
