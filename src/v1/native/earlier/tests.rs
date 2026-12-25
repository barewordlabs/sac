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
const ZERO: Duration = Duration::ZERO;
/// Set the time of the last change, to this long ago.
fn age(dir: &Path, age: Duration) {
    let time = std::time::SystemTime::now() - age;
    File::open(dir).unwrap().set_modified(time).unwrap();
}
fn count(base: &Path) -> usize {
    std::fs::read_dir(base).unwrap().count()
}
/// Tidy as often as the users of many files do together. One pass can end after
/// a directory that has to stay, if the computer is busy.
fn tidy_all(base: &Path) -> usize {
    let (mut removed, mut nothing) = (0, 0);
    while nothing < 100 {
        let now = tidy(base, ZERO, ZERO).unwrap();
        removed += now;
        nothing = if now == 0 { nothing + 1 } else { 0 };
    }
    removed
}
fn locked(path: &Path) -> FileLock {
    FileLock::exclusive(options(true).open(path).unwrap()).unwrap()
}

fn path_of(base: &Path, file: &File) -> PathBuf {
    base.join(name_of(file).unwrap())
}

#[test]
fn readers_of_earlier_builds_exclude_maintenance() {
    let tmp = tempfile::tempdir().unwrap();
    let file = live(&tmp.path().join("live"));
    let base = tmp.path().join("registry");
    assert!(exclude_readers_in(&base, &file).unwrap().is_none());
    left_behind(&base, "1-1", &["gate"]);
    assert!(exclude_readers_in(&base, &file).unwrap().is_none());
    let dir = left_behind(
        &base,
        &name_of(&file).unwrap(),
        &["gate", "users", "pin-1-1", "pin-1-2"],
    );
    // One is being admitted, or has registered.
    for name in ["gate", "users", "pin-1-2"] {
        let lock = locked(&dir.join(name));
        assert!(matches!(exclude_readers_in(&base, &file), Err(Error::Busy)));
        drop(lock);
        let excluded = exclude_readers_in(&base, &file).unwrap();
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
    let dir = path_of(&base, &file);
    check_journal_in(&base, &file).unwrap();
    left_behind(&base, dir.file_name().unwrap().to_str().unwrap(), &["gate"]);
    check_journal_in(&base, &file).unwrap();

    let new = wire::Preamble::live([9; 16]).unwrap().encode();
    let manifest = [&bytes[..128], &new, &[0; 148]].concat();
    let reuse = [
        &blake3::hash(&bytes[..BOOTSTRAP_SIZE]).as_bytes()[..],
        &[0; 100],
    ]
    .concat();
    for (name, journal) in [("manifest", &manifest), ("reuse", &reuse)] {
        std::fs::write(dir.join(name), journal).unwrap();
        let result = check_journal_in(&base, &file);
        assert!(
            matches!(&result, Err(Error::Unsupported(reason)) if reason.contains("earlier version")),
            "{result:?}"
        );
        // The file got its number from a deleted one.
        let mut other = journal.clone();
        other[20] ^= 1;
        std::fs::write(dir.join(name), other).unwrap();
        check_journal_in(&base, &file).unwrap();
        for short in [0, 10, 40] {
            std::fs::write(dir.join(name), vec![0; short]).unwrap();
            check_journal_in(&base, &file).unwrap();
        }
    }
    // The last step was writing the new preamble.
    std::fs::write(dir.join("manifest"), &manifest).unwrap();
    std::fs::write(&path, [&new[..60], &bytes[60..]].concat()).unwrap();
    assert!(check_journal_in(&base, &File::open(&path).unwrap()).is_err());
}

#[test]
fn only_what_nobody_needs_is_removed_and_in_the_end_the_base_too() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("base");
    assert_eq!(tidy(&base, ZERO, ZERO).unwrap(), 0);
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
        left_behind(&base, "3-6", &["gate", "users"]),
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
    assert_eq!(tidy(&base, GONE, UNUSED).unwrap(), 0);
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
    assert_eq!(tidy(&base, GONE, UNUSED).unwrap(), 0);
    assert!(base.exists());
    assert_eq!(tidy(&base, ZERO, ZERO).unwrap(), 0);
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
    let passes = (0..200).take_while(|_| tidy(&base, ZERO, ZERO).unwrap() == 0);
    assert!(passes.count() < 200);
    assert!(!abandoned.exists());
    assert_eq!(count(&base), locks.len());
}

#[test]
fn a_directory_waits_longer_if_its_archive_may_exist() {
    const MINUTE: Duration = Duration::from_secs(60);
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("base");
    let archive = tmp.path().join("archive");
    let file = File::create(&archive).unwrap();
    let name = name_of(&file).unwrap();
    let tidy_after = |minutes| {
        let dir = left_behind(&base, &name, &["gate"]);
        age(&dir, MINUTE * minutes);
        let removed = tidy(&base, GONE, UNUSED).unwrap() == 1;
        assert_eq!(dir.exists(), !removed);
        removed
    };
    assert!(!tidy_after(9));
    assert!(!tidy_after(11));
    assert!(!tidy_after(60 * 24 - 1));
    assert!(tidy_after(60 * 24 + 1));
    // Under another name, or only open, it is the same file.
    std::fs::rename(&archive, tmp.path().join("moved")).unwrap();
    assert!(!tidy_after(11));
    std::fs::remove_file(tmp.path().join("moved")).unwrap();
    assert!(!tidy_after(9));
    assert_eq!(tidy_after(11), cfg!(target_os = "macos"));

    // The time is not from this clock.
    let dir = left_behind(&base, &name, &["gate"]);
    let future = std::time::SystemTime::now() + UNUSED * 100;
    File::open(&dir).unwrap().set_modified(future).unwrap();
    assert_eq!(tidy(&base, ZERO, ZERO).unwrap(), 0);
    assert!(dir.exists());
}

/// Whatever is in the way, only files of earlier builds go. Everything here has
/// a name that they use, or looks like one.
#[test]
fn nothing_of_anyone_else_is_ever_removed() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("base");
    let mine = tmp.path().join("mine");
    std::fs::create_dir(&mine).unwrap();
    std::fs::set_permissions(&mine, PermissionsExt::from_mode(0o700)).unwrap();
    for name in ["gate", "plan", "pin-1-1", "document"] {
        std::fs::write(mine.join(name), name).unwrap();
    }
    let fifo = |path: PathBuf| {
        let status = std::process::Command::new("mkfifo").arg(path).status();
        assert!(status.unwrap().success());
    };
    let dir = |name: &str| left_behind(&base, name, &["gate", "pin-1-1", "plan"]);

    // Names that only look like those of earlier builds.
    let names = [
        "1",
        "1-",
        "-1",
        "1-1-1",
        "+1-1",
        "01-1",
        "1-01",
        "1-1 ",
        "a-1",
        "1-x",
        "1_1",
        ".1-1",
        "1-18446744073709551616",
        "notes",
    ];
    for name in names {
        dir(name);
    }
    // A link instead of the directory.
    symlink(&mine, base.join("2-1")).unwrap();
    // A file, and nothing else, with a right name.
    std::fs::write(base.join("2-2"), b"text").unwrap();
    // Something that does not belong there, of each kind.
    std::fs::write(dir("3-1").join("document"), b"text").unwrap();
    std::fs::create_dir(dir("3-2").join("pin-1-2")).unwrap();
    std::fs::write(base.join("3-2/pin-1-2/document"), b"text").unwrap();
    symlink(mine.join("document"), dir("3-3").join("pin-1-2")).unwrap();
    symlink("nowhere", dir("3-4").join("progress")).unwrap();
    fifo(dir("3-5").join("pin-1-2"));
    fifo(dir("3-6").join("redo"));
    std::fs::write(dir("3-7").join("manifest"), b"").unwrap();
    std::fs::write(dir("3-8").join("reuse"), b"").unwrap();
    std::fs::write(dir("3-9").join("Gate "), b"").unwrap();
    // The gate itself is something else.
    for (name, make) in [
        (
            "4-1",
            (&|path| symlink(mine.join("document"), path).unwrap()) as &dyn Fn(PathBuf),
        ),
        ("4-2", &|path| std::fs::create_dir(path).unwrap()),
        ("4-3", &fifo),
    ] {
        make(left_behind(&base, name, &["pin-1-1"]).join("gate"));
    }
    // For others, or not readable.
    for (name, mode) in [("5-1", 0o755), ("5-2", 0o710), ("5-3", 0o701)] {
        std::fs::set_permissions(dir(name), PermissionsExt::from_mode(mode)).unwrap();
    }
    // No gate, and something unknown: not even a gate is created.
    left_behind(&base, "6-1", &["document"]);

    fn all(path: &Path) -> Vec<(PathBuf, u32, Vec<u8>)> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            let row = std::fs::symlink_metadata(&path).unwrap();
            let data = if row.is_file() {
                std::fs::read(&path).unwrap()
            } else {
                vec![]
            };
            found.push((path.clone(), row.mode(), data));
            if row.is_dir() {
                found.extend(all(&path));
            }
        }
        found.sort();
        found
    }
    let before = all(tmp.path());
    let started = Instant::now();
    for _ in 0..100 {
        assert_eq!(tidy(&base, ZERO, ZERO).unwrap(), 0);
    }
    assert!(started.elapsed() < Duration::from_secs(60));
    assert_eq!(all(tmp.path()), before);

    // The same with one directory that has to go, next to all of these.
    let abandoned = dir("7-1");
    assert_eq!(tidy_all(&base), 1);
    assert!(!abandoned.exists());
    assert_eq!(all(tmp.path()), before);

    // The base is a link, or for others.
    let link = tmp.path().join("link");
    let other = tmp.path().join("other");
    left_behind(&other, "1-1", &["gate"]);
    symlink(&other, &link).unwrap();
    assert_eq!(tidy(&link, ZERO, ZERO).unwrap(), 0);
    std::fs::set_permissions(&other, PermissionsExt::from_mode(0o750)).unwrap();
    assert_eq!(tidy(&other, ZERO, ZERO).unwrap(), 0);
    assert!(other.join("1-1/gate").exists());
    std::fs::set_permissions(&other, PermissionsExt::from_mode(0o700)).unwrap();
    assert_eq!(tidy_all(&other), 1);
}

/// `sudo` with an earlier build can leave these. They stop nobody.
#[test]
fn a_base_that_an_earlier_build_cannot_have_used_is_ignored() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let file = live(&tmp.path().join("live"));
    let base = tmp.path().join("base");
    let dir = left_behind(&base, &name_of(&file).unwrap(), &["gate", "manifest"]);
    let ignored = || {
        check_journal_in(&base, &file).unwrap();
        assert!(exclude_readers_in(&base, &file).unwrap().is_none());
        assert_eq!(tidy(&base, ZERO, ZERO).unwrap(), 0);
    };
    let mode = |path: &Path, mode| {
        std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
    };
    for (path, modes) in [(&base, [0o000, 0o755]), (&dir, [0o000, 0o755])] {
        for wrong in modes {
            mode(path, wrong);
            if wrong != 0 || platform::uid() != 0 {
                ignored();
            }
            mode(path, 0o700);
        }
    }
    assert!(exclude_readers_in(&base, &file).unwrap().is_some());
    std::fs::remove_dir_all(&base).unwrap();
    ignored();
    std::fs::write(&base, b"a file").unwrap();
    ignored();
    std::fs::remove_file(&base).unwrap();
    std::os::unix::fs::symlink("nowhere", &base).unwrap();
    ignored();
}

/// A crash can happen after each step. What is left is a directory that both
/// builds can use, and that the next pass removes.
#[test]
fn an_interrupted_removal_continues() {
    let files = ["pin-1-1", "pin-1-2", "plan", "users", "gate"];
    for left in 0..=files.len() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("base");
        // The gate goes last, so it is there as long as anything else is.
        let dir = left_behind(&base, "1-1", &files[files.len() - left..]);
        assert_eq!(tidy_all(&base), 1, "{left}");
        assert!(!dir.exists());
    }
    // Without a gate, something else is going on.
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("base");
    let dir = left_behind(&base, "1-1", &["pin-1-1"]);
    assert_eq!(tidy_all(&base), 0);
    assert_eq!(count(&dir), 1);
    // One with very many files needs several passes, and keeps its gate.
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("base");
    let dir = left_behind(&base, "1-1", &["gate"]);
    for pin in 0..2 * FILES + 10 {
        std::fs::write(dir.join(format!("pin-1-{pin}")), b"").unwrap();
    }
    for remaining in [FILES + 11, 11] {
        assert_eq!(tidy(&base, ZERO, ZERO).unwrap(), 0);
        assert_eq!(count(&dir), remaining);
        assert!(dir.join("gate").exists());
    }
    assert_eq!(tidy(&base, ZERO, ZERO).unwrap(), 1);
}

/// Register as earlier builds do. Returns the open gate, and later the pin.
fn open_gate(base: &Path, dir: &Path) -> std::io::Result<File> {
    for dir in [base, dir] {
        match std::fs::DirBuilder::new().mode(0o700).create(dir) {
            Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => return Err(error),
            _ => (),
        }
    }
    let mut gate = options(true);
    gate.create(true).truncate(false).open(dir.join("gate"))
}
fn create_pin(dir: &Path, name: &str) -> std::io::Result<File> {
    options(true).create_new(true).open(dir.join(name))
}

/// An earlier build does not check that its gate still has a name. So it can be
/// admitted with one that is gone, while its registration is in the next
/// directory. For a moment that registration is not locked, and nothing but its
/// age shows that it is not abandoned.
#[test]
fn a_new_directory_is_not_taken_for_the_old_one() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("base");
    let dir = left_behind(&base, "1-1", &["gate"]);
    age(&dir, UNUSED * 2);
    let gate = open_gate(&base, &dir).unwrap();
    // One pass has just decided to remove it. Another one does.
    let parent = File::open(&base).unwrap();
    assert_eq!(tidy(&base, GONE, UNUSED).unwrap(), 1);
    drop(open_gate(&base, &dir).unwrap());
    gate.try_lock_shared().unwrap();
    let pin = create_pin(&dir, "pin-1-1").unwrap();
    for limit in [GONE, UNUSED] {
        assert!(!remove(&parent, c"1-1", limit).unwrap());
    }
    pin.try_lock().unwrap();
    assert_eq!(count(&dir), 2);
    // Once it is locked, its age does not matter.
    age(&dir, UNUSED * 2);
    assert!(remove(&parent, c"1-1", UNUSED).is_err());
    assert_eq!(count(&dir), 2);
    drop(pin);
    assert!(remove(&parent, c"1-1", UNUSED).unwrap());

    // The same without a gate: a user is about to create one.
    left_behind(&base, "1-1", &[]);
    assert!(!remove(&parent, c"1-1", GONE).unwrap());
    age(&dir, UNUSED * 2);
    assert!(remove(&parent, c"1-1", GONE).unwrap());
}

/// Users of earlier builds come and go while others remove what looks abandoned
/// after a fraction of a second. Nobody may lose a registration.
#[test]
fn a_registration_is_never_removed_while_it_is_held() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    const LIMIT: Duration = Duration::from_millis(200);
    let tmp = tempfile::tempdir().unwrap();
    let base = &tmp.path().join("base");
    let done = &AtomicBool::new(false);
    let (admitted, removed) = (&AtomicU64::new(0), &AtomicU64::new(0));
    std::thread::scope(|scope| {
        for _ in 0..3 {
            scope.spawn(move || {
                while !done.load(Ordering::Relaxed) {
                    let count = tidy(base, LIMIT, LIMIT).unwrap_or(0);
                    removed.fetch_add(count as u64, Ordering::Relaxed);
                }
            });
        }
        let users: Vec<_> = (0..6u64)
            .map(|user| {
                scope.spawn(move || {
                    for round in 0..150 {
                        let dir = base.join(format!("1-{}", (user + round) % 4));
                        let name = format!("pin-{user}-{round}");
                        let started = Instant::now();
                        let register = || -> std::io::Result<File> {
                            open_gate(base, &dir)?.try_lock_shared()?;
                            let pin = create_pin(&dir, &name)?;
                            pin.try_lock()?;
                            Ok(pin)
                        };
                        // It can fail, because its directory goes between two
                        // steps. That is why the real limits are long.
                        if let Ok(pin) = register() {
                            // On a busy computer, a step can take longer than
                            // this limit.
                            if started.elapsed() < LIMIT / 2 {
                                admitted.fetch_add(1, Ordering::Relaxed);
                                std::thread::sleep(LIMIT * (round % 3 == 0) as u32 * 2);
                                let named = std::fs::metadata(dir.join(&name));
                                let named = named.expect("the registration is gone");
                                assert_eq!(named.ino(), pin.metadata().unwrap().ino());
                            }
                            let _ = std::fs::remove_file(dir.join(&name));
                        }
                        std::thread::sleep(LIMIT * (round % 7 == 0) as u32 * 2);
                    }
                })
            })
            .collect();
        let results: Vec<_> = users.into_iter().map(|user| user.join()).collect();
        done.store(true, Ordering::Relaxed);
        for result in results {
            result.unwrap();
        }
    });
    assert!(admitted.load(Ordering::Relaxed) > 0);
    assert!(removed.load(Ordering::Relaxed) > 0);
}

/// Whoever waited for the lock can find that the directory has been removed and
/// created again. The new one belongs to someone else.
#[test]
fn a_directory_that_was_replaced_meanwhile_is_recognized() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("base");
    let dir = left_behind(&base, "1-1", &["gate"]);
    let open = |path: &Path| File::open(path).unwrap();
    let (parent, held, gate) = (open(&base), open(&dir), open(&dir.join("gate")));
    assert!(has_name(&parent, c"1-1", &held).unwrap());
    assert!(has_name(&held, c"gate", &gate).unwrap());
    // Another gate in the same directory.
    std::fs::write(dir.join("new"), b"").unwrap();
    std::fs::rename(dir.join("new"), dir.join("gate")).unwrap();
    assert!(!has_name(&held, c"gate", &gate).unwrap());
    // Another directory with the same name, a link to the old one, and nothing.
    let old = base.join("old");
    std::fs::rename(&dir, &old).unwrap();
    assert!(!has_name(&parent, c"1-1", &held).unwrap());
    left_behind(&base, "1-1", &["gate"]);
    assert!(!has_name(&parent, c"1-1", &held).unwrap());
    std::fs::remove_dir_all(&dir).unwrap();
    std::os::unix::fs::symlink(&old, &dir).unwrap();
    assert!(!has_name(&parent, c"1-1", &held).unwrap());
}

/// Locks of another computer are invisible, so nothing is removed where there
/// could be some.
#[test]
fn only_local_disks_have_reliable_locks() {
    let tmp = tempfile::tempdir().unwrap();
    assert!(has_reliable_locks(&File::open(tmp.path()).unwrap()));
    // Each system has one of these, which is not a local disk.
    let other = if cfg!(target_vendor = "apple") {
        "/System/Volumes/Data/home"
    } else {
        "/proc"
    };
    assert!(!has_reliable_locks(&File::open(other).unwrap()));
}

/// The time limit must not end a pass before it has done anything.
#[test]
fn a_slow_computer_makes_progress_too() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("base");
    for inode in 0..20 {
        left_behind(&base, &format!("1-{inode}"), &["gate"]);
    }
    let long_ago = Instant::now().checked_sub(SLOW * 10).unwrap();
    for left in (0..20).rev() {
        assert_eq!(tidy_since(long_ago, &base, ZERO, ZERO).unwrap(), 1);
        assert_eq!(count(&base), left);
    }
}

#[test]
fn a_long_listing_is_removed_in_parts() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("base");
    for inode in 0..LISTED + 100 {
        left_behind(&base, &format!("1-{inode}"), &["gate"]);
    }
    assert_eq!(tidy_all(&base), LISTED + 100);
}

/// Something else in the place of a lock or a journal stops maintenance, and it
/// never waits for it.
#[test]
fn unexpected_kinds_of_files_are_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let file = live(&tmp.path().join("live"));
    let base = tmp.path().join("base");
    let name = name_of(&file).unwrap();
    // Without a gate, nobody can have registered.
    let dir = left_behind(&base, &name, &["pin-1-1"]);
    assert!(exclude_readers_in(&base, &file).unwrap().is_none());
    std::fs::write(dir.join("gate"), b"").unwrap();
    assert!(exclude_readers_in(&base, &file).unwrap().is_some());
    for (name, excludes) in [("pin-1-2", true), ("gate", true), ("reuse", false)] {
        let path = dir.join(name);
        let _ = std::fs::remove_file(&path);
        let status = std::process::Command::new("mkfifo").arg(&path).status();
        assert!(status.unwrap().success());
        let result = if excludes {
            exclude_readers_in(&base, &file).map(drop)
        } else {
            check_journal_in(&base, &file)
        };
        assert!(matches!(result, Err(Error::Corrupt(_))), "{result:?}");
        std::fs::remove_file(&path).unwrap();
        std::fs::write(dir.join("gate"), b"").unwrap();
    }
}
