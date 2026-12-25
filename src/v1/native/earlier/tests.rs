use super::*;
use std::os::unix::fs::DirBuilderExt;

fn live(path: &Path) -> File {
    use crate::v1::resources::{ArchiveBuilder, path_from_str};
    let mut store = NativeStore::create_live(path, [7; 16]).unwrap();
    let mut builder = ArchiveBuilder::new(&mut store);
    builder
        .add_file(&path_from_str("data").unwrap(), b"content")
        .unwrap();
    let snapshot = builder.finish().unwrap();
    store.publish(snapshot).unwrap();
    drop(store);
    options(true).open(path).unwrap()
}
/// A directory as an earlier build leaves it.
fn left_behind(base: &Path, name: &str, files: &[&str]) -> PathBuf {
    let dir = base.join(name);
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700).create(&dir).unwrap();
    for file in files {
        std::fs::write(dir.join(file), b"").unwrap();
    }
    dir
}
fn count(base: &Path) -> usize {
    std::fs::read_dir(base).unwrap().count()
}
/// Tidy until a pass finds nothing, as the users of many files do together.
fn tidy_all(base: &Path) -> usize {
    std::iter::repeat_with(|| tidy(base, Duration::ZERO).unwrap())
        .take_while(|removed| *removed > 0)
        .sum()
}
fn locked(path: &Path) -> FileLock {
    FileLock::exclusive(options(true).open(path).unwrap()).unwrap()
}

#[test]
fn readers_of_earlier_builds_exclude_maintenance() {
    let tmp = tempfile::tempdir().unwrap();
    let file = live(&tmp.path().join("live"));
    let base = tmp.path().join("registry");
    let dir = directory(&base, &file).unwrap();
    assert!(exclude_readers_in(&dir).unwrap().is_none());
    let name = dir.file_name().unwrap().to_str().unwrap();
    left_behind(&base, name, &["gate", "pin-1-1", "pin-1-2"]);
    // One is being admitted, or has registered.
    for name in ["gate", "pin-1-2"] {
        let lock = locked(&dir.join(name));
        assert!(matches!(exclude_readers_in(&dir), Err(Error::Busy)));
        drop(lock);
        let excluded = exclude_readers_in(&dir).unwrap();
        assert!(excluded.is_some());
        let gate = options(true).open(dir.join("gate")).unwrap();
        assert!(matches!(FileLock::exclusive(gate), Err(Error::Busy)));
    }
}

/// Earlier builds lock the whole file for writing.
#[test]
fn writers_of_earlier_builds_and_users_of_this_one_exclude_each_other() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("live");
    let file = live(&path);
    let earlier = FileLock::exclusive(file).unwrap();
    assert!(matches!(NativeReader::open(&path), Err(Error::Busy)));
    assert!(matches!(NativeStore::open(&path, true), Err(Error::Busy)));
    drop(earlier);
    let lock = || FileLock::exclusive(options(true).open(&path).unwrap());
    let reader = NativeReader::open(&path).unwrap();
    assert!(matches!(lock(), Err(Error::Busy)));
    drop(reader);
    let store = NativeStore::open(&path, true).unwrap();
    assert!(matches!(lock(), Err(Error::Busy)));
    let pin = store.pin().unwrap();
    drop(store);
    assert!(matches!(lock(), Err(Error::Busy)));
    drop(pin);
    lock().unwrap();
}

#[test]
fn a_journal_of_an_earlier_build_stops_only_the_file_that_it_is_for() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("live");
    let file = live(&path);
    let bytes = std::fs::read(&path).unwrap();
    let base = tmp.path().join("registry");
    let dir = directory(&base, &file).unwrap();
    check_journal_in(&dir, &file).unwrap();
    left_behind(&base, dir.file_name().unwrap().to_str().unwrap(), &["gate"]);
    check_journal_in(&dir, &file).unwrap();

    let new = wire::Preamble::live([9; 16]).unwrap().encode();
    let manifest = [&bytes[..128], &new, &[0; 148]].concat();
    let reuse = [
        &blake3::hash(&bytes[..BOOTSTRAP_SIZE]).as_bytes()[..],
        &[0; 100],
    ]
    .concat();
    for (name, journal) in [("manifest", &manifest), ("reuse", &reuse)] {
        std::fs::write(dir.join(name), journal).unwrap();
        let result = check_journal_in(&dir, &file);
        assert!(
            matches!(&result, Err(Error::Unsupported(reason)) if reason.contains("earlier version")),
            "{result:?}"
        );
        // The file got its number from a deleted one.
        let mut other = journal.clone();
        other[20] ^= 1;
        std::fs::write(dir.join(name), other).unwrap();
        check_journal_in(&dir, &file).unwrap();
        for short in [0, 10, 40] {
            std::fs::write(dir.join(name), vec![0; short]).unwrap();
            check_journal_in(&dir, &file).unwrap();
        }
    }
    // The last step was writing the new preamble.
    std::fs::write(dir.join("manifest"), &manifest).unwrap();
    std::fs::write(&path, [&new[..60], &bytes[60..]].concat()).unwrap();
    assert!(check_journal_in(&dir, &File::open(&path).unwrap()).is_err());
}

#[test]
fn only_what_nobody_needs_is_removed_and_in_the_end_the_base_too() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("base");
    assert_eq!(tidy(&base, Duration::ZERO).unwrap(), 0);
    for inode in 0..300 {
        left_behind(&base, &format!("1-{inode}"), &["gate"]);
    }
    left_behind(&base, "2-1", &[]);
    let files = ["gate", "users", "pin-1-1", "plan", ".sac-tmp-x"];
    left_behind(&base, "2-2", &files);
    let kept = [
        left_behind(&base, "3-1", &["gate", "manifest", "plan"]),
        left_behind(&base, "3-2", &["gate", "reuse"]),
        left_behind(&base, "3-3", &["gate", "notes"]),
        left_behind(&base, "3-4", &["gate"]),
        left_behind(&base, "3-5", &["gate", "pin-1-1"]),
        left_behind(&base, "3-6", &["users"]),
        left_behind(&base, "other", &["gate"]),
    ];
    let elsewhere = left_behind(tmp.path(), "elsewhere", &["gate"]);
    std::os::unix::fs::symlink(&elsewhere, base.join("4-1")).unwrap();
    let locks = [
        locked(&kept[3].join("gate")),
        locked(&kept[4].join("pin-1-1")),
        locked(&kept[5].join("users")),
    ];
    // Someone may just have started to use these.
    assert_eq!(tidy(&base, ABANDONED).unwrap(), 0);
    assert_eq!(count(&base), 310);

    assert_eq!(tidy_all(&base), 302);
    assert_eq!(count(&base), 8);
    assert!(kept.iter().all(|dir| dir.exists()));
    assert_eq!(count(&kept[0]), 3);
    assert_eq!(count(&elsewhere), 1);
    drop(locks);
    assert_eq!(tidy_all(&base), 3);

    std::fs::remove_file(base.join("4-1")).unwrap();
    for dir in kept {
        let _ = std::fs::remove_dir_all(dir);
    }
    assert_eq!(tidy(&base, ABANDONED).unwrap(), 0);
    assert!(base.exists());
    assert_eq!(tidy(&base, Duration::ZERO).unwrap(), 0);
    assert!(!base.exists());
}

#[test]
fn directories_in_use_do_not_hide_abandoned_ones() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("base");
    let locks: Vec<_> = (0..200)
        .map(|inode| locked(&left_behind(&base, &format!("1-{inode}"), &["gate"]).join("gate")))
        .collect();
    let abandoned = left_behind(&base, "2-1", &["gate"]);
    // One pass finds it with a chance of one in three.
    let passes = (0..200).take_while(|_| tidy(&base, Duration::ZERO).unwrap() == 0);
    assert!(passes.count() < 200);
    assert!(!abandoned.exists());
    assert_eq!(count(&base), locks.len());
}
