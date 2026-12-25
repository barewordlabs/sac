//! Surveys of damaged archives, and extraction of what is intact.
#![cfg(all(feature = "native", any(unix, windows)))]
use sac::{
    MemoryStore, PositionalStore,
    resources::{ArchiveBuilder, ArchiveReader, DamageScope, EntryKind, Limits, path_from_str},
};
use std::{collections::BTreeMap, path::Path};

type Files = BTreeMap<String, Vec<u8>>;

/// Files that are stored in their directory pages and files with parts of their
/// own, in enough directories that these have several pages.
fn archive() -> (Vec<u8>, Files) {
    let mut store = MemoryStore::sealed();
    let mut files = Files::new();
    let mut builder = ArchiveBuilder::new(&mut store);
    builder.set_page_limit(2048).unwrap();
    for directory in ["a", "b/deep", "c"] {
        for i in 0..60u32 {
            let length = if i % 3 == 0 { 60_000 } else { 20 };
            let bytes: Vec<u8> = blake3::Hasher::new()
                .update(format!("{directory}/{i}").as_bytes())
                .finalize_xof()
                .bytes(length);
            let path = format!("{directory}/{i:03}");
            builder
                .add_file(&path_from_str(&path).unwrap(), &bytes)
                .unwrap();
            files.insert(path, bytes);
        }
    }
    builder
        .add_symlink(&path_from_str("link").unwrap(), b"a/000")
        .unwrap();
    let snapshot = builder.finish().unwrap();
    store.publish(snapshot).unwrap();
    (store.as_bytes().to_vec(), files)
}
trait Bytes {
    fn bytes(self, length: usize) -> Vec<u8>;
}
impl Bytes for blake3::OutputReader {
    fn bytes(mut self, length: usize) -> Vec<u8> {
        let mut bytes = vec![0; length];
        self.fill(&mut bytes);
        bytes
    }
}
fn read(root: &Path) -> Files {
    fn walk(root: &Path, directory: &Path, files: &mut Files) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            let kind = std::fs::symlink_metadata(&path).unwrap().file_type();
            if kind.is_dir() {
                walk(root, &path, files);
            } else if kind.is_file() {
                let name = path.strip_prefix(root).unwrap().to_str().unwrap();
                files.insert(name.replace('\\', "/"), std::fs::read(&path).unwrap());
            }
        }
    }
    let mut files = Files::new();
    walk(root, root, &mut files);
    files
}

#[test]
fn an_intact_archive_has_no_damage() {
    let (bytes, files) = archive();
    let store = PositionalStore::open(bytes).unwrap();
    let snapshot = store.reader().snapshot().unwrap();
    let reader = ArchiveReader::open(&store, snapshot, Limits::default()).unwrap();
    let survey = reader.survey_damage().unwrap();
    assert!(survey.is_intact());
    assert_eq!(survey.files, files.len() as u64);
    assert_eq!(survey.entries, files.len() as u64 + 5);
    let total = files.values().map(|bytes| bytes.len() as u64).sum::<u64>();
    assert_eq!(survey.logical_bytes, total);
}

/// Damage at every place, one after the other: what is extracted is right, what
/// is missing is listed, and nothing else is missing.
#[test]
fn extraction_returns_every_file_that_the_damage_did_not_touch() {
    let (bytes, files) = archive();
    let directory = tempfile::tempdir().unwrap();
    let (mut no_damage, mut file_damage, mut directory_damage) = (0, 0, 0);
    for round in 0..160 {
        let mut damaged = bytes.clone();
        // Without the preamble or the root, which the last 64 KiB hold, an
        // archive does not open. Every fourth round zeroes a whole block, as a
        // lost sector does.
        let position = 128 + (round * 7919 * 101) % (bytes.len() - 65_536 - 128);
        if round % 4 == 0 {
            let end = (position + 4096).min(bytes.len() - 65_536);
            damaged[position..end].fill(0);
        } else {
            damaged[position] ^= 0x10;
        }
        let store = PositionalStore::open(damaged).unwrap();
        let snapshot = store.reader().snapshot().unwrap();
        let reader = ArchiveReader::open(&store, snapshot, Limits::default()).unwrap();
        let survey = reader.survey_damage().unwrap();
        // Reading each file on its own agrees with the survey.
        let lists_lost = survey
            .damaged
            .iter()
            .any(|entry| entry.scope == DamageScope::Directory);
        for (path, bytes) in &files {
            let path = path_from_str(path).unwrap();
            let listed = survey.damaged.iter().any(|entry| entry.path == path);
            match reader.read_file_bounded(&path, 1 << 20) {
                Ok(Some((_, found))) => assert!(&found == bytes && !listed),
                Ok(None) => panic!("a file is gone without an error"),
                Err(_) => assert!(listed || lists_lost),
            }
        }
        // Writing is slow, because it is durable. A few of each kind are enough.
        let extracted = if lists_lost {
            &mut directory_damage
        } else if survey.is_intact() {
            &mut no_damage
        } else {
            &mut file_damage
        };
        *extracted += 1;
        if *extracted > 5 {
            continue;
        }
        let tree = directory.path().join(format!("tree-{round}"));
        if survey.is_intact() {
            // A flip in padding or in a hint that no check covers.
            reader.extract_tree(&tree).unwrap();
            assert!(read(&tree) == files);
            continue;
        }
        assert!(reader.extract_tree(&tree).is_err());
        assert!(!tree.exists());
        let report = reader.extract_tree_undamaged(&tree, &survey).unwrap();
        let found = read(&tree);
        assert_eq!(found.len() as u64, survey.files);
        assert_eq!(
            (report.files, report.entries),
            (survey.files, survey.entries)
        );
        let mut lost_lists = Vec::new();
        let mut lost_files = Vec::new();
        for entry in &survey.damaged {
            let path = String::from_utf8(entry.path.join(&b'/')).unwrap();
            assert!(!entry.reason.is_empty());
            match entry.scope {
                DamageScope::File => lost_files.push(path),
                DamageScope::Directory => lost_lists.push(path),
            }
        }
        for (path, bytes) in &files {
            match found.get(path) {
                Some(found) => assert!(found == bytes, "{path} is wrong"),
                None => assert!(
                    lost_files.contains(path)
                        || lost_lists
                            .iter()
                            .any(|list| list.is_empty() || path.starts_with(list)),
                    "{path} is missing without a word: {:?}",
                    survey.damaged
                ),
            }
        }
        assert!(found.keys().all(|path| files.contains_key(path)));
        // One place costs at most the files of one directory.
        assert!(files.len() - found.len() <= 60, "{:?}", survey.damaged);

        let contained = directory.path().join(format!("contained-{round}"));
        let report = reader.extract_undamaged(&contained, &survey).unwrap();
        assert_eq!(report.files, survey.files);
        assert!(read(&contained.join("content")) == found);
        assert!(contained.join("report.cbor").exists());
    }
    assert!(
        file_damage > 50 && directory_damage > 0,
        "{file_damage} {directory_damage}"
    );
}

#[test]
fn a_survey_of_another_archive_does_not_hide_damage() {
    let (bytes, _) = archive();
    let mut damaged = bytes.clone();
    damaged[5000] ^= 1;
    let store = PositionalStore::open(damaged).unwrap();
    let snapshot = store.reader().snapshot().unwrap();
    let reader = ArchiveReader::open(&store, snapshot, Limits::default()).unwrap();
    let survey = reader.survey_damage().unwrap();
    assert!(!survey.is_intact());
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("tree");
    let nothing = sac::resources::DamageSurvey::default();
    assert!(reader.extract_tree_undamaged(&path, &nothing).is_err());
    assert!(!path.exists());
}

#[test]
fn limits_stop_a_survey_instead_of_looking_like_damage() {
    let (bytes, _) = archive();
    let store = PositionalStore::open(bytes).unwrap();
    let snapshot = store.reader().snapshot().unwrap();
    for limits in [
        Limits {
            max_entries: 20,
            ..Limits::default()
        },
        Limits {
            max_decoded_bytes: 100_000,
            ..Limits::default()
        },
        Limits {
            max_logical_bytes: 100_000,
            ..Limits::default()
        },
    ] {
        let reader = ArchiveReader::open(&store, snapshot, limits).unwrap();
        assert!(matches!(reader.survey_damage(), Err(sac::Error::Limit(_))));
    }
    let reader = ArchiveReader::open(&store, snapshot, Limits::default()).unwrap();
    let kinds = reader.list().unwrap();
    assert_eq!(
        kinds
            .iter()
            .filter(|e| e.kind == EntryKind::Symlink)
            .count(),
        1
    );
}
