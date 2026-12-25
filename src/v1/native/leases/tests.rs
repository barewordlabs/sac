use super::*;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

fn publish(store: &mut NativeStore, data: &[u8]) {
    use crate::v1::resources::{ArchiveBuilder, path_from_str};
    let mut builder = ArchiveBuilder::new(store);
    builder
        .add_file(&path_from_str("data").unwrap(), data)
        .unwrap();
    let snapshot = builder.finish().unwrap();
    store.publish(snapshot).unwrap();
}
fn live(path: &Path) -> NativeStore {
    let mut store = NativeStore::create_live(path, [7; 16]).unwrap();
    publish(&mut store, b"first");
    store
}
/// Always the same number of bytes, which do not compress.
fn data(seed: u8) -> Vec<u8> {
    let mut bytes = vec![0; 70_000];
    let mut random = blake3::Hasher::new().update(&[seed]).finalize_xof();
    random.fill(&mut bytes);
    bytes
}
/// The publications that maintenance by this store would keep, and the prefix.
fn needed(store: &NativeStore) -> Result<(Vec<ObjectHash>, u64)> {
    let domain = store.domain()?;
    let _gate = domain.gate(true)?;
    let (roots, protected) = roots(&domain, &store.reader.header, 1000)?;
    Ok((roots.iter().map(|root| root.hash).collect(), protected))
}
fn current(store: &NativeStore) -> ObjectHash {
    store.root().unwrap().root.hash
}

#[test]
fn maintenance_sees_what_every_kind_of_reader_needs() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("live");
    let alias = tmp.path().join("alias");
    let mut store = live(&path);
    std::fs::hard_link(&path, &alias).unwrap();
    assert_eq!(needed(&store).unwrap(), (vec![], 0));

    let first = current(&store);
    let pin = store.pin().unwrap();
    let independent = NativeReader::open(&path).unwrap();
    publish(&mut store, b"second");
    let second = current(&store);
    let linked = NativeReader::open(&alias).unwrap();
    let mut follower = NativeStore::open(&path, false).unwrap();
    publish(&mut store, b"third");
    let third = current(&store);
    let given = NativeReader::open_file(File::open(&alias).unwrap()).unwrap();
    assert_eq!(needed(&store).unwrap().0, [first, second, third]);

    // Two readers of one publication are independent.
    drop(pin);
    assert_eq!(needed(&store).unwrap().0, [first, second, third]);
    drop(independent);
    assert_eq!(needed(&store).unwrap().0, [second, third]);
    drop(linked);
    assert_eq!(needed(&store).unwrap().0, [second, third]);
    assert!(follower.refresh_read_only().unwrap());
    assert_eq!(needed(&store).unwrap().0, [third]);
    drop(given);
    assert_eq!(needed(&store).unwrap().0, [third]);
    drop(follower);
    assert_eq!(needed(&store).unwrap(), (vec![], 0));
}

#[test]
fn many_readers_of_many_publications_are_all_found() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("live");
    let mut store = live(&path);
    let mut readers = Vec::new();
    let mut expected = Vec::new();
    for round in 0..60u32 {
        publish(&mut store, &round.to_le_bytes());
        // Neither the order of the locks nor their owners are the order in the
        // file.
        expected.push(current(&store));
        readers.push(if round % 3 == 0 {
            store.pin().unwrap()
        } else {
            NativeReader::open(&path).unwrap()
        });
    }
    readers.sort_by_key(|reader| reader.root().unwrap().root.hash.0);
    while !readers.is_empty() {
        assert_eq!(needed(&store).unwrap().0, expected);
        let dropped = readers.pop().unwrap().root().unwrap().root.hash;
        expected.retain(|hash| *hash != dropped);
    }
    assert_eq!(needed(&store).unwrap().0, []);
}

/// The caller of `open_file` can have copies of the descriptor, and copies share
/// all locks.
#[test]
fn readers_from_copies_of_one_descriptor_are_independent() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("live");
    let mut store = live(&path);
    let first = current(&store);
    let file = File::open(&path).unwrap();
    let one = NativeReader::open_file(file.try_clone().unwrap()).unwrap();
    let two = NativeReader::open_file(file.try_clone().unwrap()).unwrap();
    publish(&mut store, b"second");
    let three = NativeReader::open_file(file.try_clone().unwrap()).unwrap();
    drop(one);
    assert_eq!(needed(&store).unwrap().0, [first, current(&store)]);
    drop(two);
    assert_eq!(needed(&store).unwrap().0, [current(&store)]);
    drop(file);
    three.validate().unwrap();
    drop(three);
    assert_eq!(needed(&store).unwrap().0, []);

    // Nobody can maintain a file without a name.
    let file = File::open(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    NativeReader::open_file(file).unwrap().validate().unwrap();
}

#[test]
fn a_pin_reads_a_replaced_file_and_does_not_affect_the_new_one() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("live");
    let mut store = live(&path);
    publish(&mut store, b"second");
    let pin = store.pin().unwrap();
    let mut follower = NativeStore::open(&path, false).unwrap();
    store.compact().unwrap();
    assert_eq!(needed(&store).unwrap().0, []);
    pin.validate().unwrap();
    assert!(follower.refresh_read_only().unwrap());
    assert_eq!(needed(&store).unwrap().0, [current(&store)]);
    drop((pin, follower));
    assert_eq!(needed(&store).unwrap().0, []);
    // The lock of the writer has moved to the new file.
    assert!(matches!(NativeStore::open(&path, true), Err(Error::Busy)));
    drop(store);
    NativeStore::open(&path, true).unwrap();
}

#[test]
fn one_writer_and_any_number_of_readers_use_a_file() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("live");
    let alias = tmp.path().join("alias");
    let store = live(&path);
    std::fs::hard_link(&path, &alias).unwrap();
    let reader = NativeReader::open(&path).unwrap();
    for path in [&path, &alias] {
        assert!(matches!(NativeStore::open(path, true), Err(Error::Busy)));
        NativeStore::open(path, false).unwrap();
    }
    assert!(matches!(store.domain().unwrap().writer(), Err(Error::Busy)));
    drop(store);
    let store = NativeStore::open(&alias, true).unwrap();
    assert!(matches!(NativeStore::open(&path, true), Err(Error::Busy)));
    // A pin shares the descriptor of the locks, but not the right to write.
    let pin = store.pin().unwrap();
    drop(store);
    let store = NativeStore::open(&path, true).unwrap();
    drop((pin, reader, store));
}

#[test]
fn maintenance_and_admission_exclude_each_other() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("live");
    let store = live(&path);
    let own = store.domain().unwrap();
    let other = Domain::enter(&options(false).open(&path).unwrap()).unwrap();
    let writable = Domain::enter(&options(true).open(&path).unwrap()).unwrap();

    let maintenance = own.gate(true).unwrap();
    for domain in [&own, &other, &writable] {
        assert!(matches!(domain.gate(false), Err(Error::Busy)));
        assert!(matches!(domain.gate(true), Err(Error::Busy) | Err(_)));
    }
    assert!(matches!(NativeReader::open(&path), Err(Error::Busy)));
    drop(maintenance);

    let admitted = [&own, &own, &other, &writable].map(|domain| domain.gate(false).unwrap());
    assert!(matches!(own.gate(true), Err(Error::Busy)));
    let [one, two, three, four] = admitted;
    drop((one, three));
    assert!(matches!(own.gate(true), Err(Error::Busy)));
    drop(two);
    assert!(matches!(own.gate(true), Err(Error::Busy)));
    drop(four);
    drop(own.gate(true).unwrap());
    drop(writable.gate(true).unwrap());
}

/// Threads of one process that open the file separately exclude each other as
/// processes do.
#[test]
fn admission_stays_exclusive_under_contention() {
    const EXCLUSIVE: u64 = 1 << 32;
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("live");
    drop(live(&path));
    let (inside, entered) = (AtomicU64::new(0), AtomicU64::new(0));
    std::thread::scope(|scope| {
        for thread in 0..8 {
            let (path, inside, entered) = (&path, &inside, &entered);
            scope.spawn(move || {
                let shared = Domain::enter(&options(true).open(path).unwrap()).unwrap();
                for round in 0..2000 {
                    let domain = if round % 2 == 0 {
                        shared.clone()
                    } else {
                        Domain::enter(&options(true).open(path).unwrap()).unwrap()
                    };
                    let exclusive = (thread + round) % 5 == 0;
                    let own = if exclusive { EXCLUSIVE } else { 1 };
                    match domain.gate(exclusive) {
                        Ok(_gate) => {
                            let others = inside.fetch_add(own, Ordering::SeqCst);
                            assert!(others < EXCLUSIVE, "maintenance runs elsewhere");
                            assert!(!exclusive || others == 0, "a user is admitted elsewhere");
                            inside.fetch_sub(own, Ordering::SeqCst);
                            entered.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(Error::Busy) => (),
                        Err(error) => panic!("{error}"),
                    }
                }
            });
        }
    });
    assert!(entered.load(Ordering::Relaxed) > 0);
}

/// Space is reclaimed and overwritten while readers come and go. Each of them
/// must be able to read all that it was admitted to.
#[test]
fn readers_are_safe_from_reclamation_at_any_moment() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("live");
    let mut store = live(&path);
    let done = AtomicBool::new(false);
    let validated = AtomicU64::new(0);
    struct Done<'a>(&'a AtomicBool);
    impl Drop for Done<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    std::thread::scope(|scope| {
        // Also after a panic.
        let _done = Done(&done);
        for _ in 0..4 {
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    match NativeReader::open(&path) {
                        Ok(reader) => {
                            std::thread::yield_now();
                            match reader.validate() {
                                Ok(_) => validated.fetch_add(1, Ordering::Relaxed),
                                Err(Error::Busy) => 0,
                                Err(error) => panic!("{error}"),
                            };
                        }
                        Err(Error::Busy) => (),
                        Err(error) => panic!("{error}"),
                    }
                }
            });
        }
        for round in 0..40u8 {
            // A reader never makes the writer fail, also when it could reuse
            // the space of an earlier round.
            publish(&mut store, &data(round));
            match store.reclaim_online(Default::default()) {
                Ok(_) | Err(Error::Busy) => (),
                Err(error) => panic!("{error}"),
            }
        }
    });
    assert!(validated.load(Ordering::Relaxed) > 0);
}

#[test]
fn a_writer_appends_while_a_reader_keeps_it_from_reusing_space() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("live");
    let mut store = live(&path);
    for seed in 0..4 {
        publish(&mut store, &data(seed));
    }
    store.reclaim_online(Default::default()).unwrap();
    let end = store.file_len();
    let reader = Domain::enter(&options(false).open(&path).unwrap()).unwrap();
    let validation = reader.gate(false).unwrap();
    let appended = store.put(7, 1, &data(10), &[]).unwrap();
    assert!(appended.address.offset >= end);
    drop(validation);
    let end = store.file_len();
    let reused = store.put(7, 1, &data(11), &[]).unwrap();
    assert!(reused.address.offset < end);
    assert_eq!(store.file_len(), end);
    for (reference, seed) in [(appended, 10), (reused, 11)] {
        assert_eq!(store.get(reference).unwrap().bytes, data(seed));
    }
    publish(&mut store, b"last");
    store.validate().unwrap();
}

#[test]
fn the_system_ends_the_registration_of_a_killed_reader() {
    use std::io::BufRead;
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("live");
    let store = live(&path);
    let home = tmp.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "v1::native::maintenance::tests::pin_child",
            "--nocapture",
        ])
        .env("SAC_TEST_PIN_FILE", &path)
        // Programs need not agree on anything but the file.
        .env("HOME", &home)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    while !line.contains("reader-ready") {
        line.clear();
        assert_ne!(output.read_line(&mut line).unwrap(), 0);
    }
    assert_eq!(needed(&store).unwrap().0, [current(&store)]);
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());
    assert_eq!(needed(&store).unwrap(), (vec![], 0));
    assert_eq!(std::fs::read_dir(&home).unwrap().count(), 0);
}

/// A process that a thread starts has copies of all descriptors for a moment,
/// and with them the locks.
#[test]
fn locks_end_with_their_owner_while_a_copy_of_the_descriptor_is_open() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("live");
    let store = live(&path);
    let copy = store.domain().unwrap().file.try_clone().unwrap();
    let pin = store.pin().unwrap();
    drop(store);
    let store = NativeStore::open(&path, true).unwrap();
    assert_eq!(needed(&store).unwrap().0, [current(&store)]);
    drop(pin);
    assert_eq!(needed(&store).unwrap().0, []);
    drop(copy);
}

#[test]
fn unknown_locks_stop_maintenance() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("live");
    let store = live(&path);
    let other = options(false).open(&path).unwrap();
    for (start, length) in [(PINS + 12288, 100), (PINS + 12288 + 3, 1), (PINS + 9, 1)] {
        lock_range(&other, RangeLock::Shared, start, length).unwrap();
        assert!(needed(&store).is_err());
        lock_range(&other, RangeLock::Free, start, length).unwrap();
        needed(&store).unwrap();
    }
}
