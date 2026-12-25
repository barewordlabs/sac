//! Snapshots, scans and compaction of a [`MemtableStore`], checked against an
//! ordered map.
#![cfg(feature = "native")]
use sac::{Error, MemtableOptions, MemtableSnapshot, MemtableStore, Mutation, Result};
use std::{
    collections::BTreeMap,
    ops::Bound,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

type Model = BTreeMap<Vec<u8>, Vec<u8>>;

fn options() -> MemtableOptions {
    MemtableOptions {
        flush_interval: Duration::from_secs(3600),
        ..Default::default()
    }
}
fn create(directory: &Path) -> MemtableStore {
    MemtableStore::create(directory.join("db.sac"), [5; 16], options()).unwrap()
}
/// A small deterministic generator, so that a failure can be repeated.
struct Random(u64);
impl Random {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 33) % limit
    }
    /// Short keys over a few bytes, so that prefixes and extremes are common.
    fn key(&mut self) -> Vec<u8> {
        let length = self.below(5);
        (0..length)
            .map(|_| [0, 1, b'a', 0xfe, 0xff][self.below(5) as usize])
            .collect()
    }
}
fn rows(range: impl Iterator<Item = Result<(Vec<u8>, Vec<u8>)>>) -> Vec<(Vec<u8>, Vec<u8>)> {
    range.collect::<Result<_>>().unwrap()
}
fn check(snapshot: &MemtableSnapshot, model: &Model, random: &mut Random) {
    assert_eq!(snapshot.len(), model.len() as u64);
    assert_eq!(snapshot.is_empty(), model.is_empty());
    let bytes = model.values().map(|value| value.len() as u64).sum::<u64>();
    assert_eq!(snapshot.logical_bytes(), bytes);
    assert_eq!(rows(snapshot.iter()), Vec::from_iter(model.clone()));
    for _ in 0..6 {
        let (start, end) = (random.key(), random.key());
        assert_eq!(snapshot.get(&start).unwrap(), model.get(&start).cloned());
        let prefixed: Vec<_> = model
            .iter()
            .filter(|(key, _)| key.starts_with(&start))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        assert_eq!(rows(snapshot.prefix(&start)), prefixed);
        for bounds in [
            (Bound::Included(&start), Bound::Excluded(&end)),
            (Bound::Excluded(&start), Bound::Included(&end)),
            (Bound::Excluded(&start), Bound::Excluded(&end)),
            (Bound::Included(&start), Bound::Included(&end)),
            (Bound::Unbounded, Bound::Included(&end)),
            (Bound::Excluded(&start), Bound::Unbounded),
        ] {
            // An ordered map panics on these; a scan has nothing to show.
            let expected: Vec<_> = model
                .iter()
                .filter(|(key, _)| {
                    (match bounds.0 {
                        Bound::Included(start) => *key >= start,
                        Bound::Excluded(start) => *key > start,
                        Bound::Unbounded => true,
                    }) && match bounds.1 {
                        Bound::Included(end) => *key <= end,
                        Bound::Excluded(end) => *key < end,
                        Bound::Unbounded => true,
                    }
                })
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect();
            let bounds = (bounds.0.cloned(), bounds.1.cloned());
            assert_eq!(rows(snapshot.range::<Vec<u8>, _>(bounds)), expected);
        }
    }
}

#[test]
fn scans_agree_with_an_ordered_map_through_checkpoints_compactions_and_reopening() {
    for seed in 0..3 {
        let directory = tempfile::tempdir().unwrap();
        let mut random = Random(seed);
        let mut store = create(directory.path());
        let mut model = Model::new();
        // Each with what it must still show at the end.
        let mut earlier: Vec<(MemtableSnapshot, Model)> = Vec::new();
        for step in 0..40 {
            let mut batch = Vec::new();
            for _ in 0..=random.below(24) {
                let key = random.key();
                let value = (random.below(3) > 0).then(|| {
                    // Some values do not fit into a directory page.
                    let length = [0, 3, 200, 70_000][random.below(4) as usize];
                    vec![step as u8; length]
                });
                match &value {
                    Some(value) => model.insert(key.clone(), value.clone()),
                    None => model.remove(&key),
                };
                batch.push((key, value));
            }
            let batch: Vec<_> = batch
                .iter()
                .map(|(key, value)| match value {
                    Some(value) => Mutation::Put { key, value },
                    None => Mutation::Delete { key },
                })
                .collect();
            store.write_batch(&batch).unwrap();
            match random.below(12) {
                0..4 => drop(store.flush().unwrap()),
                4 => drop(store.compact().unwrap()),
                5 => {
                    store.close().unwrap();
                    store =
                        MemtableStore::open(directory.path().join("db.sac"), options()).unwrap();
                }
                // Without a last checkpoint, so that the log is replayed.
                6 => {
                    drop(store);
                    store =
                        MemtableStore::open(directory.path().join("db.sac"), options()).unwrap();
                }
                _ => (),
            }
            let snapshot = store.snapshot().unwrap();
            assert_eq!(snapshot.sequence(), step + 1);
            check(&snapshot, &model, &mut random);
            if random.below(6) == 0 {
                earlier.push((snapshot, model.clone()));
            }
        }
        store.snapshot().unwrap().verify().unwrap();
        store.close().unwrap();
        // Snapshots do not change, and do not need the store.
        for (snapshot, model) in &earlier {
            check(snapshot, model, &mut random);
        }
    }
}

#[test]
fn a_scan_of_a_few_keys_reads_a_few_pages() {
    let directory = tempfile::tempdir().unwrap();
    let store = create(directory.path());
    let key = |i: u32| format!("{i:08}").into_bytes();
    for start in (0..100_000).step_by(1000) {
        let keys: Vec<_> = (start..start + 1000).map(key).collect();
        let batch: Vec<_> = keys
            .iter()
            .map(|key| Mutation::Put { key, value: b"v" })
            .collect();
        store.write_batch(&batch).unwrap();
    }
    store.close().unwrap();
    let store = MemtableStore::open(directory.path().join("db.sac"), options()).unwrap();
    let snapshot = store.snapshot().unwrap();
    let found = rows(snapshot.range(key(50_000)..key(50_010)));
    assert_eq!(found.len(), 10);
    assert_eq!(found[0].0, key(50_000));
    assert_eq!(rows(snapshot.range(key(99_998)..)).len(), 2);
    assert_eq!(rows(snapshot.range(..key(3))).len(), 3);
}

#[test]
fn compaction_runs_beside_writers_readers_and_snapshots() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("db.sac");
    let store = MemtableStore::create(
        &path,
        [5; 16],
        MemtableOptions {
            flush_interval: Duration::from_millis(5),
            ..Default::default()
        },
    )
    .unwrap();
    for round in 0..40u32 {
        let keys: Vec<_> = (0..500u32).map(|i| (i * 7).to_be_bytes()).collect();
        let value = round.to_be_bytes();
        let batch: Vec<_> = keys
            .iter()
            .map(|key| Mutation::Put { key, value: &value })
            .collect();
        store.write_batch(&batch).unwrap();
        store.flush().unwrap();
    }
    let before = store.statistics().unwrap().file_bytes;
    let old = store.snapshot().unwrap();
    let stop = AtomicBool::new(false);
    let written = std::thread::scope(|scope| {
        let writers: Vec<_> = (0..3u8)
            .map(|writer| {
                let (store, stop) = (&store, &stop);
                scope.spawn(move || {
                    let mut count = 0u32;
                    while !stop.load(Ordering::Relaxed) {
                        let key = [&[0xf0 + writer][..], &count.to_be_bytes()].concat();
                        store.put(&key, &count.to_be_bytes()).unwrap();
                        assert_eq!(store.get(&key).unwrap().unwrap(), count.to_be_bytes());
                        count += 1;
                    }
                    count
                })
            })
            .collect();
        for _ in 0..4 {
            store.compact().unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        writers
            .into_iter()
            .map(|writer| writer.join().unwrap())
            .collect::<Vec<_>>()
    });
    let statistics = store
        .compact()
        .map(|_| store.statistics().unwrap())
        .unwrap();
    assert_eq!(statistics.compactions, 5);
    assert!(statistics.failure.is_none());
    assert!(statistics.file_bytes < before / 4 + 64 * written.iter().sum::<u32>() as u64 + 65536);
    assert_eq!(
        statistics.file_bytes,
        std::fs::metadata(&path).unwrap().len()
    );
    assert_eq!(old.iter().count(), 500);
    store.close().unwrap();
    let store = MemtableStore::open(&path, options()).unwrap();
    let snapshot = store.snapshot().unwrap();
    for (writer, count) in written.iter().enumerate() {
        assert_eq!(
            snapshot.prefix(&[0xf0 + writer as u8]).count(),
            *count as usize
        );
    }
    assert_eq!(
        snapshot.len(),
        500 + written.iter().map(|n| u64::from(*n)).sum::<u64>()
    );
    snapshot.verify().unwrap();
    // Beside the store there is only its WAL (and on Windows the NTFS
    // publication-fence directory).
    let names: Vec<_> = std::fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(
        names.iter().all(
            |name| name.starts_with("db.sac") || (cfg!(windows) && name == ".sac1-publication")
        ),
        "{names:?}"
    );
}

#[test]
fn a_damaged_page_fails_the_reads_that_need_it_and_ends_a_scan() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("db.sac");
    let store = create(directory.path());
    let key = |i: u32| format!("{i:08}").into_bytes();
    let keys: Vec<_> = (0..4000).map(key).collect();
    for keys in keys.chunks(1000) {
        let batch: Vec<_> = keys
            .iter()
            .map(|key| Mutation::Put { key, value: key })
            .collect();
        store.write_batch(&batch).unwrap();
    }
    // Without the pages that later ones replaced, the middle of the file is a
    // leaf that is in use.
    store.compact().unwrap();
    store.close().unwrap();
    let mut bytes = std::fs::read(&path).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0xff;
    std::fs::write(&path, &bytes).unwrap();
    let store = MemtableStore::open(&path, options()).unwrap();
    let snapshot = store.snapshot().unwrap();
    let failed = keys.iter().filter(|key| snapshot.get(key).is_err()).count();
    assert!((1..=400).contains(&failed), "{failed} keys are unreadable");
    let mut scan = snapshot.iter();
    let last = scan.by_ref().find(Result::is_err).unwrap();
    assert!(matches!(last, Err(Error::Corrupt(_))));
    assert!(scan.next().is_none());
    assert!(snapshot.verify().is_err());
}
