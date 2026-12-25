use sac::v1::resources::{
    ArchiveBuilder, ArchiveReader, Limits, Lookup, SparseSegment, path_from_str,
};
use sac::v1::{MemoryStore, ObjectStore, PositionalStore};

fn path(name: &str) -> Vec<Vec<u8>> {
    path_from_str(name).unwrap()
}
fn packed(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut store = MemoryStore::sealed();
    store.set_compression_level(0);
    let mut builder = ArchiveBuilder::new(&mut store);
    for (name, bytes) in files {
        builder.add_file(&path(name), bytes).unwrap();
    }
    let snapshot = builder.finish().unwrap();
    store.publish(snapshot).unwrap();
    store.as_bytes().to_vec()
}

#[test]
fn traversal_files_read_inline_and_extent_bodies_at_the_visited_path() {
    let body = vec![42; 32 * 1024];
    let bytes = packed(&[("dir/large", &body), ("dir/small", b"abc")]);
    let store = PositionalStore::open(bytes).unwrap();
    let reader = ArchiveReader::open(
        &store,
        store.reader().snapshot().unwrap(),
        Limits::default(),
    )
    .unwrap();
    let mut files = Vec::new();
    reader
        .visit_entries_with_files(|entry, file| {
            if let Some(file) = file {
                assert!(file.read_bounded(2).is_err());
                files.push((entry.path, file.read_bounded(body.len())?));
            } else {
                assert_eq!(entry.path, path("dir"));
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(
        files,
        vec![
            (path("dir/large"), body),
            (path("dir/small"), b"abc".to_vec())
        ]
    );
}

#[test]
fn tiny_sealed_archive_and_verified_absence() {
    let payload = b"a tiny twenty bytes!";
    let bytes = packed(&[("hello.txt", payload)]);
    assert!(bytes.len() - payload.len() <= 768, "{}", bytes.len());
    let store = PositionalStore::open(bytes).unwrap();
    let reader = ArchiveReader::open(
        &store,
        store.reader().snapshot().unwrap(),
        Limits::default(),
    )
    .unwrap();
    assert_eq!(
        reader
            .read_range(&path("hello.txt"), 0, payload.len())
            .unwrap(),
        payload
    );
    assert!(matches!(
        reader.lookup(&path("missing")).unwrap(),
        Lookup::NoMatchUnverified
    ));
    let token = reader.validate_directory(&[]).unwrap();
    assert!(matches!(
        reader.lookup_validated(&token, b"missing").unwrap(),
        Lookup::NotFound
    ));
    let report = reader.verify().unwrap();
    assert_eq!(report.files, 1);
    assert!(report.core_checked);
    assert!(!report.physical_checked);
}

#[test]
fn borrowed_namespace_verification_counts_shared_routes_and_enforces_limits() {
    use sac::cbor::{Value::*, encode};
    let mut store = MemoryStore::sealed();
    let leaf = store
        .put(
            3,
            1,
            &encode(&Array(vec![Array(vec![
                Bytes(b"file".to_vec()),
                Uint(0),
                sac::cbor::text_map(vec![
                    ("mode", Uint(0o644)),
                    (
                        "org.example.data",
                        Array(vec![Text("metadata".into()), Uint(42)]),
                    ),
                ]),
                Array(vec![Uint(3), Uint(0), Bytes(b"abc".to_vec())]),
            ])])),
            &[],
        )
        .unwrap();
    let directory = store
        .put(
            3,
            1,
            &encode(&Array(vec![
                Array(vec![Bytes(b"a".to_vec()), Uint(1), Map(vec![]), Uint(0)]),
                Array(vec![Bytes(b"b".to_vec()), Uint(1), Map(vec![]), Uint(0)]),
                Array(vec![
                    Bytes(b"link".to_vec()),
                    Uint(2),
                    Map(vec![]),
                    Bytes(b"a/file".to_vec()),
                ]),
            ])),
            &[leaf],
        )
        .unwrap();
    let snapshot = sac::v1::resources::snapshot(&mut store, directory, vec![], vec![]).unwrap();
    store.publish(snapshot).unwrap();
    let reader = ArchiveReader::open(&store, snapshot, Limits::default()).unwrap();
    let report = reader.verify().unwrap();
    assert_eq!(
        (report.entries, report.files, report.logical_bytes),
        (5, 2, 6)
    );
    let mut names = Vec::new();
    reader
        .visit_entries(&mut |entry| {
            names.push(entry.path);
            Ok(())
        })
        .unwrap();
    assert_eq!(
        names,
        [
            path("a"),
            path("a/file"),
            path("b"),
            path("b/file"),
            path("link")
        ]
    );
    assert_eq!(reader.read_range(&path("b/file"), 0, 3).unwrap(), b"abc");
    for limits in [
        Limits {
            max_entries: 4,
            ..Limits::default()
        },
        Limits {
            max_logical_bytes: 5,
            ..Limits::default()
        },
        Limits {
            max_depth: 0,
            ..Limits::default()
        },
    ] {
        assert!(matches!(
            ArchiveReader::open(&store, snapshot, limits)
                .unwrap()
                .verify(),
            Err(sac::Error::Limit(_))
        ));
    }
}

#[test]
fn sealed_export_does_not_reload_childless_objects_for_postorder() {
    struct Counted<'a> {
        source: PositionalStore<&'a [u8]>,
        payload_reads: std::cell::Cell<usize>,
    }
    impl ObjectStore for Counted<'_> {
        fn get(&self, reference: sac::ObjectRef) -> sac::Result<sac::CanonicalObject> {
            let object = self.source.get(reference)?;
            if object.kind == 7 {
                self.payload_reads.set(self.payload_reads.get() + 1);
            }
            Ok(object)
        }
        fn put(
            &mut self,
            _: u16,
            _: u16,
            _: &[u8],
            _: &[sac::ObjectRef],
        ) -> sac::Result<sac::ObjectRef> {
            unreachable!("read-only source");
        }
    }
    let payload = vec![5; 128 << 10];
    let bytes = packed(&[("one-chunk", &payload)]);
    let source = Counted {
        source: PositionalStore::open(bytes.as_slice()).unwrap(),
        payload_reads: std::cell::Cell::new(0),
    };
    let snapshot = source.source.reader().snapshot().unwrap();
    let archive = ArchiveReader::open(&source, snapshot, Limits::default()).unwrap();
    assert!(archive.verify().unwrap().content_verified);
    assert_eq!(
        source.payload_reads.replace(0),
        1,
        "one read per byte occurrence"
    );
    let exported = sac::pack_snapshot(&source, snapshot, Vec::new()).unwrap();
    // One authenticated read checks the extent role and supplies the bytes
    // to the destination, without an eager role read or postorder reload.
    assert_eq!(source.payload_reads.get(), 1);
    let store = PositionalStore::open(exported).unwrap();
    let root = store.reader().snapshot().unwrap();
    assert_eq!(root.hash, snapshot.hash);
    let archive = ArchiveReader::open(&store, root, Limits::default()).unwrap();
    assert_eq!(
        archive
            .read_range(&path("one-chunk"), 0, payload.len())
            .unwrap(),
        payload
    );
}

#[cfg(feature = "native")]
#[test]
fn combined_export_enforces_namespace_and_graph_frame_budget() {
    let data = vec![11; 384 << 10];
    let bytes = packed(&[("chunked", &data)]);
    let source = PositionalStore::open(bytes.as_slice()).unwrap();
    let publication = source.reader().publication.unwrap();
    let snapshot = source.reader().snapshot().unwrap();
    let mut rejected_by_verification_only = false;
    let mut accepted = false;
    for max_frames in 8..40 {
        let limits = Limits {
            max_frames,
            ..Limits::default()
        };
        let reader = ArchiveReader::open(&source, snapshot, limits.clone()).unwrap();
        let copy =
            sac::pack_commit_with_limits(&source, publication.root, Vec::new(), limits.clone());
        let combined =
            reader.pack_verified_commit(publication.root, Vec::new(), limits.max_temp_bytes);
        match (reader.verify(), copy, combined) {
            (Ok(_), Ok(expected), Ok(actual)) => {
                assert_eq!(expected, actual);
                accepted = true;
            }
            (
                Err(sac::Error::Limit("frame visits")),
                Ok(_),
                Err(sac::Error::Limit("frame visits")),
            ) => {
                rejected_by_verification_only = true;
            }
            (_, Err(sac::Error::Limit("frame visits")), Err(sac::Error::Limit("frame visits"))) => {
            }
            result => panic!("inconsistent frame budget at {max_frames}: {result:?}"),
        }
    }
    assert!(rejected_by_verification_only);
    assert!(accepted);
}

#[cfg(feature = "native")]
#[test]
fn combined_export_checks_extent_geometry_and_deferred_byte_roles() {
    use sac::cbor::{Value::*, encode};

    for (file_length, extent_length, leaf_kind, expected_error) in [
        (5, 4, 7, "extent root length mismatch"),
        (5, 5, 7, "extent byte length"),
        (4, 4, 10, "core child role kind or schema"),
    ] {
        let mut source = MemoryStore::sealed();
        let leaf = source.put(leaf_kind, 1, b"data", &[]).unwrap();
        let extent = source
            .put(
                5,
                1,
                &encode(&Array(vec![Array(vec![Uint(extent_length), Uint(0)])])),
                &[leaf],
            )
            .unwrap();
        let directory = source
            .put(
                3,
                1,
                &encode(&Array(vec![Array(vec![
                    Bytes(b"file".to_vec()),
                    Uint(0),
                    Map(vec![]),
                    Array(vec![Uint(file_length), Uint(1), Uint(0)]),
                ])])),
                &[extent],
            )
            .unwrap();
        let snapshot =
            sac::v1::resources::snapshot(&mut source, directory, vec![], vec![]).unwrap();
        let commit = source
            .put(
                1,
                1,
                &encode(&Array(vec![Uint(0), Null, Null])),
                &[snapshot],
            )
            .unwrap();
        let limits = Limits::default();
        let reader = ArchiveReader::open(&source, snapshot, limits.clone()).unwrap();
        assert!(matches!(reader.verify(),
            Err(sac::Error::Corrupt(message)) if message == expected_error));
        let mut output = Vec::new();
        assert!(matches!(
            reader.pack_verified_commit(commit, &mut output, limits.max_temp_bytes),
            Err(sac::Error::Corrupt(message)) if message == expected_error
        ));
        assert!(PositionalStore::open(output).is_err());
    }
}

#[test]
fn extent_ranges_and_combined_export_use_borrowed_pages_and_payloads() {
    use sac::cbor::{Value::*, encode};

    struct BorrowedExtents<'a>(&'a MemoryStore);
    impl ObjectStore for BorrowedExtents<'_> {
        fn get(&self, reference: sac::ObjectRef) -> sac::Result<sac::CanonicalObject> {
            let object = self.0.get(reference)?;
            assert!(
                !matches!(object.kind, 5..=7),
                "extent requested an owned object"
            );
            Ok(object)
        }
        fn visit_verified(
            &self,
            reference: sac::ObjectRef,
            visitor: &mut dyn FnMut(sac::ObjectView<'_>) -> sac::Result<()>,
        ) -> sac::Result<()> {
            self.0.visit_verified(reference, visitor)
        }
        fn put(
            &mut self,
            _: u16,
            _: u16,
            _: &[u8],
            _: &[sac::ObjectRef],
        ) -> sac::Result<sac::ObjectRef> {
            unreachable!("read-only source")
        }
    }
    let mut source = MemoryStore::sealed();
    let bytes = source.put(7, 1, b"data", &[]).unwrap();
    let mut leaves = Vec::new();
    for rows in [
        vec![Array(vec![Uint(4), Uint(0)]), Array(vec![Uint(2), Null])],
        vec![Array(vec![Uint(2), Null]), Array(vec![Uint(4), Uint(0)])],
    ] {
        leaves.push(source.put(5, 1, &encode(&Array(rows)), &[bytes]).unwrap());
    }
    let extent = source
        .put(
            6,
            1,
            &encode(&Array(vec![
                Uint(1),
                Array(vec![
                    Array(vec![Uint(6), Uint(0)]),
                    Array(vec![Uint(12), Uint(1)]),
                ]),
            ])),
            &leaves,
        )
        .unwrap();
    let directory = source
        .put(
            3,
            1,
            &encode(&Array(vec![Array(vec![
                Bytes(b"file".to_vec()),
                Uint(0),
                Map(vec![]),
                Array(vec![Uint(12), Uint(1), Uint(0)]),
            ])])),
            &[extent],
        )
        .unwrap();
    let snapshot = sac::resources::snapshot(&mut source, directory, vec![], vec![]).unwrap();
    let commit = sac::resources::commit(&mut source, snapshot, None, None).unwrap();
    let borrowed = BorrowedExtents(&source);
    let archive = ArchiveReader::open(&borrowed, snapshot, Limits::default()).unwrap();
    assert!(archive.verify().unwrap().content_verified);
    let expected = b"data\0\0\0\0data";
    assert_eq!(archive.read_range(&path("file"), 0, 12).unwrap(), expected);
    assert_eq!(
        archive.read_range(&path("file"), 3, 7).unwrap(),
        expected[3..10]
    );
    let shallow = ArchiveReader::open(
        &borrowed,
        snapshot,
        Limits {
            max_depth: 0,
            ..Limits::default()
        },
    )
    .unwrap();
    assert!(matches!(
        shallow.read_range(&path("file"), 0, 12),
        Err(sac::Error::Limit("path depth"))
    ));
    #[cfg(feature = "native")]
    {
        let seal = archive
            .pack_verified_commit(commit, Vec::new(), Limits::default().max_temp_bytes)
            .unwrap();
        let sealed = PositionalStore::open(seal).unwrap();
        let archive = ArchiveReader::open(
            &sealed,
            sealed.reader().snapshot().unwrap(),
            Limits::default(),
        )
        .unwrap();
        archive.verify().unwrap();
        assert_eq!(archive.read_range(&path("file"), 0, 12).unwrap(), expected);
    }
    #[cfg(not(feature = "native"))]
    let _ = commit;
}
#[test]
fn split_pages_nested_raw_names_cross_chunk_and_sparse_ranges() {
    let mut store = MemoryStore::sealed();
    let mut builder = ArchiveBuilder::new(&mut store);
    builder.set_chunk_size(16384).unwrap();
    for i in 0..24 {
        builder
            .add_file(&path(&format!("dir/{i:04}.bin")), &vec![i as u8; 8192])
            .unwrap();
    }
    let raw = vec![b"dir".to_vec(), vec![0xff, 0xfe]];
    builder.add_file(&raw, b"raw byte name").unwrap();
    let data: Vec<u8> = (0..70000)
        .map(|i| ((i * 31 + i / 256) % 251) as u8)
        .collect();
    builder.add_file(&path("chunked"), &data).unwrap();
    builder
        .add_sparse(
            &path("sparse"),
            vec![
                SparseSegment::Data(b"prefix".to_vec()),
                SparseSegment::Hole(1 << 20),
                SparseSegment::Data(b"tail".to_vec()),
            ],
        )
        .unwrap();
    let root = builder.finish().unwrap();
    store.publish(root).unwrap();
    let opened = PositionalStore::open(store.as_bytes().to_vec()).unwrap();
    let reader = ArchiveReader::open(
        &opened,
        opened.reader().snapshot().unwrap(),
        Limits::default(),
    )
    .unwrap();
    assert_eq!(
        reader.read_range(&path("chunked"), 16380, 64).unwrap(),
        data[16380..16444]
    );
    assert_eq!(
        reader.read_range(&path("sparse"), 4, 8).unwrap(),
        [b'i', b'x', 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(reader.read_range(&raw, 0, 13).unwrap(), b"raw byte name");
    let mut count = 0;
    reader
        .visit_entries(&mut |_| {
            count += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(count, 28);
    assert!(reader.verify().unwrap().core_checked);
}

#[test]
fn persistent_edit_keeps_unchanged_payload_identity() {
    let mut store = MemoryStore::sealed();
    let (root, directory) = {
        let mut builder = ArchiveBuilder::new(&mut store);
        builder.add_file(&path("a"), &vec![11; 10000]).unwrap();
        builder.add_file(&path("b"), b"old").unwrap();
        let directory = builder.directory_root().unwrap();
        (builder.finish().unwrap(), directory)
    };
    let old = ArchiveReader::open(&store, root, Limits::default())
        .unwrap()
        .read_range(&path("a"), 0, 10000)
        .unwrap();
    let mut editor = ArchiveBuilder::from_directory(&mut store, directory, Limits::default());
    editor
        .set_file(&path("b"), b"new", sac::cbor::Value::Map(Vec::new()))
        .unwrap();
    let next = editor.finish().unwrap();
    let reader = ArchiveReader::open(&store, next, Limits::default()).unwrap();
    assert_eq!(reader.read_range(&path("a"), 0, 10000).unwrap(), old);
    assert_eq!(reader.read_range(&path("b"), 0, 3).unwrap(), b"new");
}

#[test]
fn persistent_deletion_collapses_branches_and_preserves_siblings() {
    let mut store = MemoryStore::sealed();
    let mut builder = ArchiveBuilder::new(&mut store);
    for i in 0..24 {
        builder
            .add_file(&path(&format!("d/{i:04}")), &vec![i as u8; 8192])
            .unwrap();
    }
    for i in 0..23 {
        builder.remove_file(&path(&format!("d/{i:04}"))).unwrap();
    }
    let snapshot = builder.finish().unwrap();
    let reader = ArchiveReader::open(&store, snapshot, Limits::default()).unwrap();
    assert_eq!(
        reader.read_range(&path("d/0023"), 0, 8192).unwrap(),
        vec![23; 8192]
    );
    assert_eq!(reader.list().unwrap().len(), 2);
    reader.verify().unwrap();
}

#[test]
fn sparse_logical_limits_and_shared_directory_expansion_are_charged() {
    let mut store = MemoryStore::sealed();
    let limits = Limits {
        max_file_bytes: 100,
        ..Default::default()
    };
    let mut builder = ArchiveBuilder::with_limits(&mut store, limits);
    assert!(
        builder
            .add_sparse(&path("bomb"), vec![SparseSegment::Hole(101)])
            .is_err()
    );
    let mut child = store.put(3, 1, &[0x80], &[]).unwrap();
    for _ in 0..10 {
        use sac::cbor::Value as V;
        let row = |name: &[u8]| {
            V::Array(vec![
                V::Bytes(name.to_vec()),
                V::Uint(1),
                V::Map(Vec::new()),
                V::Uint(0),
            ])
        };
        let body = sac::cbor::encode(&V::Array(vec![row(b"a"), row(b"b")]));
        child = store.put(3, 1, &body, &[child]).unwrap();
    }
    let root = sac::v1::resources::snapshot(&mut store, child, Vec::new(), Vec::new()).unwrap();
    let limits = Limits {
        max_entries: 100,
        ..Default::default()
    };
    let reader = ArchiveReader::open(&store, root, limits).unwrap();
    assert!(reader.visit_entries(&mut |_| Ok(())).is_err());
}

#[test]
fn malformed_off_path_index_cannot_prove_absence() {
    use sac::cbor::{Value as V, encode};
    let mut store = MemoryStore::sealed();
    let entry = |name: &[u8]| {
        V::Array(vec![
            V::Bytes(name.to_vec()),
            V::Uint(0),
            V::Map(Vec::new()),
            V::Array(vec![V::Uint(0), V::Uint(0), V::Bytes(Vec::new())]),
        ])
    };
    let hidden = store
        .put(3, 1, &encode(&V::Array(vec![entry(b"z")])), &[])
        .unwrap();
    let normal = store
        .put(
            3,
            1,
            &encode(&V::Array(vec![entry(b"b"), entry(b"c")])),
            &[],
        )
        .unwrap();
    let branch = V::Array(vec![
        V::Uint(1),
        V::Array(vec![
            V::Array(vec![V::Bytes(b"a".to_vec()), V::Uint(0)]),
            V::Array(vec![V::Bytes(b"c".to_vec()), V::Uint(1)]),
        ]),
    ]);
    let directory = store
        .put(4, 1, &encode(&branch), &[hidden, normal])
        .unwrap();
    let snapshot =
        sac::v1::resources::snapshot(&mut store, directory, Vec::new(), Vec::new()).unwrap();
    let reader = ArchiveReader::open(&store, snapshot, Limits::default()).unwrap();
    assert!(matches!(
        reader.lookup(&path("z")).unwrap(),
        Lookup::NoMatchUnverified
    ));
    assert!(reader.validate_directory(&[]).is_err());
    assert!(reader.verify().is_err());
}

#[cfg(all(feature = "native", unix))]
#[test]
fn extraction_maps_unsafe_names_preserves_report_and_never_clobbers() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = packed(&[
        ("hello.txt", b"hello"),
        ("A", b"upper"),
        ("a", b"lower"),
        ("report.cbor", b"archive file"),
    ]);
    let store = PositionalStore::open(bytes).unwrap();
    let reader = ArchiveReader::open(
        &store,
        store.reader().snapshot().unwrap(),
        Limits::default(),
    )
    .unwrap();
    let destination = dir.path().join("output");
    let report = reader.extract(&destination).unwrap();
    assert_eq!(report.files, 4);
    assert_eq!(
        std::fs::read(destination.join("content/hello.txt")).unwrap(),
        b"hello"
    );
    assert_eq!(
        std::fs::read(destination.join("content/report.cbor")).unwrap(),
        b"archive file"
    );
    assert!(destination.join("report.cbor").is_file());
    assert!(reader.extract(&destination).is_err());
    assert_eq!(
        std::fs::read(destination.join("content/a")).unwrap(),
        b"lower"
    );
}

#[cfg(all(feature = "native", unix))]
#[test]
fn tree_extraction_restores_names_or_refuses_what_the_host_cannot_hold() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = packed(&[
        ("Read Me.TXT", b"mixed case and a space"),
        ("nested/Deep File", b"nested"),
        ("report.cbor", b"archive file"),
    ]);
    let store = PositionalStore::open(bytes).unwrap();
    let reader = ArchiveReader::open(
        &store,
        store.reader().snapshot().unwrap(),
        Limits::default(),
    )
    .unwrap();
    let destination = dir.path().join("tree");
    let report = reader.extract_tree(&destination).unwrap();
    assert_eq!((report.files, report.mapped_entries), (3, 0));
    assert_eq!(
        std::fs::read(destination.join("Read Me.TXT")).unwrap(),
        b"mixed case and a space"
    );
    assert_eq!(
        std::fs::read(destination.join("nested/Deep File")).unwrap(),
        b"nested"
    );
    assert_eq!(
        std::fs::read(destination.join("report.cbor")).unwrap(),
        b"archive file"
    );
    assert!(reader.extract_tree(&destination).is_err());
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(leftovers, ["tree"]);

    // Two names that differ only by case are one name on some filesystems.
    // The tree is then refused whole; it is never silently merged or renamed.
    let bytes = packed(&[("A", b"upper"), ("a", b"lower")]);
    let store = PositionalStore::open(bytes).unwrap();
    let reader = ArchiveReader::open(
        &store,
        store.reader().snapshot().unwrap(),
        Limits::default(),
    )
    .unwrap();
    let destination = dir.path().join("case");
    match reader.extract_tree(&destination) {
        Ok(_) => {
            assert_eq!(std::fs::read(destination.join("A")).unwrap(), b"upper");
            assert_eq!(std::fs::read(destination.join("a")).unwrap(), b"lower");
        }
        Err(error) => {
            assert!(matches!(error, sac::v1::Error::Unsupported(_)), "{error}");
            assert!(!destination.exists());
        }
    }
}

#[cfg(all(feature = "native", unix))]
#[test]
fn extraction_checks_expanded_entry_limits_before_touching_the_filesystem() {
    use sac::v1::cbor::{Value, encode};
    // Each level names the level below twice, so 20 small pages expand to
    // more than a million entries.
    let mut store = MemoryStore::sealed();
    let file = Value::Array(vec![
        Value::Bytes(b"f".to_vec()),
        Value::Uint(0),
        Value::Map(vec![]),
        Value::Array(vec![
            Value::Uint(1),
            Value::Uint(0),
            Value::Bytes(b"x".to_vec()),
        ]),
    ]);
    let mut directory = store
        .put(3, 1, &encode(&Value::Array(vec![file])), &[])
        .unwrap();
    for _ in 0..20 {
        let child = |name: &[u8]| {
            Value::Array(vec![
                Value::Bytes(name.to_vec()),
                Value::Uint(1),
                Value::Map(vec![]),
                Value::Uint(0),
            ])
        };
        directory = store
            .put(
                3,
                1,
                &encode(&Value::Array(vec![child(b"a"), child(b"b")])),
                &[directory],
            )
            .unwrap();
    }
    let snapshot = sac::v1::resources::snapshot(&mut store, directory, vec![], vec![]).unwrap();
    store.publish(snapshot).unwrap();
    let store = PositionalStore::open(store.as_bytes().to_vec()).unwrap();
    let reader = ArchiveReader::open(
        &store,
        store.reader().snapshot().unwrap(),
        Limits {
            max_entries: 10_000,
            ..Limits::default()
        },
    )
    .unwrap();
    // The destination's parent does not exist. Reaching the filesystem first
    // would report that instead of the exhausted entry limit.
    let dir = tempfile::tempdir().unwrap();
    for destination in [
        dir.path().join("missing/contained"),
        dir.path().join("missing/tree"),
    ] {
        let contained = destination.ends_with("contained");
        let error = if contained {
            reader.extract(&destination)
        } else {
            reader.extract_tree(&destination)
        }
        .unwrap_err();
        assert!(matches!(error, sac::v1::Error::Limit(_)), "{error}");
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[cfg(feature = "native")]
#[test]
fn salvage_rebuilds_damaged_locators_and_requires_root_authority() {
    use sac::v1::{ObjectHash, ReadAt};
    let mut bytes = packed(&[("a", &vec![37; 65536]), ("b", b"small")]);
    let original = PositionalStore::open(bytes.clone()).unwrap();
    let expected = original.reader().snapshot().unwrap().hash;
    let directory = ArchiveReader::open(
        &original,
        original.reader().snapshot().unwrap(),
        Limits::default(),
    )
    .unwrap()
    .directory_root();
    let at = directory.address.offset as usize;
    let stored = u32::from_le_bytes(bytes[at + 8..at + 12].try_into().unwrap()) as usize;
    // Locator hints are outside canonical identity; overwrite the first one.
    bytes[at + 56 + stored..at + 56 + stored + 12].fill(0xff);
    assert!(
        PositionalStore::open(bytes.clone())
            .and_then(|store| ArchiveReader::open(
                &store,
                store.reader().snapshot().unwrap(),
                Limits::default()
            )?
            .verify())
            .is_err()
    );
    let mut recovered = MemoryStore::sealed();
    let report =
        sac::v1::resources::salvage(&bytes, None, &mut recovered, Limits::default()).unwrap();
    assert_eq!(report.snapshot_id, expected);
    assert!(!report.attachments_preserved);
    assert_eq!(
        ArchiveReader::open(&recovered, report.snapshot, Limits::default())
            .unwrap()
            .read_range(&path("a"), 19990, 10)
            .unwrap(),
        vec![37; 10]
    );
    // Removing publication authority never promotes an encountered orphan.
    let length = ReadAt::len(&bytes).unwrap();
    bytes.truncate(length as usize - 160);
    assert!(
        sac::v1::resources::salvage(&bytes, None, &mut MemoryStore::sealed(), Limits::default())
            .is_err()
    );
    let selected = sac::v1::resources::salvage(
        &bytes,
        Some(expected),
        &mut MemoryStore::sealed(),
        Limits::default(),
    )
    .unwrap();
    assert_eq!(selected.snapshot_id, expected);
    assert!(
        sac::v1::resources::salvage(
            &bytes,
            Some(ObjectHash([0; 32])),
            &mut MemoryStore::sealed(),
            Limits::default()
        )
        .is_err()
    );
}

#[cfg(feature = "native")]
#[test]
fn salvage_limits_fail_before_oversized_work() {
    let bytes = packed(&[("a", b"payload")]);
    let store = PositionalStore::open(bytes.clone()).unwrap();
    let expected = store.reader().snapshot().unwrap().hash;
    let limits = Limits {
        max_decoded_bytes: 0,
        ..Default::default()
    };
    assert!(matches!(
        sac::v1::resources::salvage(&bytes, Some(expected), &mut MemoryStore::sealed(), limits),
        Err(sac::v1::Error::Limit(_))
    ));
    let limits = Limits {
        max_temp_bytes: 0,
        ..Default::default()
    };
    assert!(matches!(
        sac::v1::resources::salvage(&bytes, Some(expected), &mut MemoryStore::sealed(), limits),
        Err(sac::v1::Error::Limit(_))
    ));
}

#[cfg(feature = "native")]
#[test]
fn salvage_spills_long_profile_history_without_namespace_depth_limit() {
    use sac::cbor::{Value as V, encode};
    use sac::v1::resources::{Profile, snapshot};
    let mut source = MemoryStore::sealed();
    let mut previous = None;
    for n in 0..1001u64 {
        let body = encode(&V::Array(vec![
            V::Text("test.history".into()),
            V::Text("node".into()),
            V::Uint(1),
            V::Bytes(encode(&V::Uint(n))),
        ]));
        let children = previous.into_iter().collect::<Vec<_>>();
        previous = Some(source.put(8, 1, &body, &children).unwrap());
    }
    let body = encode(&V::Array(vec![
        V::Text("test.history".into()),
        V::Text("root".into()),
        V::Uint(1),
        V::Bytes(encode(&V::Uint(0))),
    ]));
    let profile = source.put(8, 1, &body, &[previous.unwrap()]).unwrap();
    let directory = source.put(3, 1, &[0x80], &[]).unwrap();
    let root = snapshot(
        &mut source,
        directory,
        vec![Profile {
            id: "test.history".into(),
            version: 1,
            root: profile,
        }],
        vec![],
    )
    .unwrap();
    source.publish(root).unwrap();
    let limits = Limits {
        max_depth: 4,
        ..Default::default()
    };
    let mut destination = MemoryStore::sealed();
    let recovered = sac::v1::resources::salvage(
        &source.as_bytes().to_vec(),
        None,
        &mut destination,
        limits.clone(),
    )
    .unwrap();
    assert_eq!(recovered.snapshot.hash, root.hash);
    let reader = ArchiveReader::open(&destination, recovered.snapshot, limits).unwrap();
    assert!(reader.verify().unwrap().core_checked);
}

#[test]
fn borrowed_file_storage_descriptors_preserve_inline_and_extent_identity() {
    use sac::resources::FileContents;
    let mut store = MemoryStore::sealed();
    let mut builder = ArchiveBuilder::new(&mut store);
    builder.add_file(&path("inline"), b"bytes").unwrap();
    builder.add_file(&path("large"), &[5; 65536]).unwrap();
    builder.add_symlink(&path("link"), b"inline").unwrap();
    let snapshot = builder.finish().unwrap();
    let reader = ArchiveReader::open(&store, snapshot, Limits::default()).unwrap();
    reader.verify().unwrap();
    let inline = reader.lookup_shared(&path("inline")).unwrap().unwrap();
    assert!(matches!(
        inline.file_contents().unwrap(),
        Some(FileContents::Inline(b"bytes"))
    ));
    let extent = reader.lookup_shared(&path("large")).unwrap().unwrap();
    let Some(FileContents::Extents { length, root }) = extent.file_contents().unwrap() else {
        panic!()
    };
    assert_eq!(length, 65536);
    assert_eq!(store.get_verified_shared(root).unwrap().kind, 5);
    let link = reader.lookup_shared(&path("link")).unwrap().unwrap();
    assert!(link.file_contents().unwrap().is_none());
    drop(reader);
    let mut builder = ArchiveBuilder::new(&mut store);
    builder
        .set_files_batch(&[(
            path("copy"),
            FileContents::Extents { length, root },
            sac::cbor::Value::Map(vec![]),
        )])
        .unwrap();
    let copied = builder.finish().unwrap();
    let reader = ArchiveReader::open(&store, copied, Limits::default()).unwrap();
    reader.verify().unwrap();
    let view = reader.lookup_shared(&path("copy")).unwrap().unwrap();
    assert!(
        matches!(view.file_contents().unwrap(),Some(FileContents::Extents{root:r,..}) if r==root)
    );
}

#[cfg(feature = "native")]
#[test]
fn deep_directory_tree_extracts_with_bounded_file_descriptors() {
    let mut store = MemoryStore::sealed();
    let mut builder = ArchiveBuilder::new(&mut store);
    let mut components: Vec<Vec<u8>> = Vec::with_capacity(121);
    for depth in 0..120u32 {
        components.push(format!("d{depth}").into_bytes());
    }
    components.push(b"leaf.txt".to_vec());
    builder.add_file(&components, b"deep-payload-ok").unwrap();
    let snapshot = builder.finish().unwrap();
    let reader = ArchiveReader::open(&store, snapshot, Limits::default()).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let contained = dir.path().join("contained");
    let report = reader.extract(&contained).unwrap();
    assert_eq!(report.entries, 121);
    assert_eq!(report.files, 1);
    let mut leaf_path = contained.join("content");
    for part in &components {
        leaf_path.push(std::str::from_utf8(part).unwrap());
    }
    assert_eq!(std::fs::read(&leaf_path).unwrap(), b"deep-payload-ok");

    let tree = dir.path().join("tree");
    let tree_report = reader.extract_tree(&tree).unwrap();
    assert_eq!(tree_report.entries, 121);
    assert_eq!(tree_report.files, 1);
    let mut tree_leaf = tree;
    for part in &components {
        tree_leaf.push(std::str::from_utf8(part).unwrap());
    }
    assert_eq!(std::fs::read(&tree_leaf).unwrap(), b"deep-payload-ok");
}

#[cfg(feature = "native")]
#[test]
fn extract_tree_case_collision_leaves_no_stage_residue() {
    let mut store = MemoryStore::sealed();
    let mut builder = ArchiveBuilder::new(&mut store);
    builder.add_file(&path("Alpha"), b"upper").unwrap();
    builder.add_file(&path("alpha"), b"lower").unwrap();
    let snapshot = builder.finish().unwrap();
    let reader = ArchiveReader::open(&store, snapshot, Limits::default()).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    match reader.extract_tree(&out) {
        Ok(report) => {
            // Case-sensitive filesystem: both files must exist intact.
            assert_eq!(report.files, 2);
            assert_eq!(std::fs::read(out.join("Alpha")).unwrap(), b"upper");
            assert_eq!(std::fs::read(out.join("alpha")).unwrap(), b"lower");
        }
        Err(sac::v1::Error::Unsupported(_)) => {
            // Case-insensitive filesystem: destination must not exist and no
            // temporary `.sac-extract-*` stage directories may remain.
            assert!(!out.exists());
            let leftover: Vec<_> = std::fs::read_dir(dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert!(leftover.is_empty(), "leftover stage dirs: {leftover:?}");
            // Contained extraction must still succeed on the same archive.
            let contained = dir.path().join("contained");
            let report = reader.extract(&contained).unwrap();
            assert_eq!(report.files, 2);
            assert!(report.mapped_entries >= 1);
        }
        Err(other) => panic!("unexpected extract_tree error: {other:?}"),
    }
}

#[test]
fn deep_directory_tree_runs_within_one_mib_stack() {
    // Windows executables default to a 1 MiB main-thread stack. Deep archives
    // near `Limits::default().max_depth` (256) must not recurse on the call
    // stack during build, verification, listing, damage survey, extraction, or
    // removal.
    let handle = std::thread::Builder::new()
        .name("sac-1mib-stack".into())
        .stack_size(1024 * 1024)
        .spawn(|| {
            const DEPTH: usize = 200;
            let mut components: Vec<Vec<u8>> = Vec::with_capacity(DEPTH + 1);
            // Short names, so that the path is within the limit of the system
            // also in a temporary directory with a long name.
            for _ in 0..DEPTH {
                components.push(b"d".to_vec());
            }
            components.push(b"leaf.txt".to_vec());

            let mut store = MemoryStore::sealed();
            let mut builder = ArchiveBuilder::new(&mut store);
            builder.add_file(&components, b"deep-1mib-ok").unwrap();
            let snapshot = builder.finish().unwrap();

            let reader = ArchiveReader::open(&store, snapshot, Limits::default()).unwrap();
            let report = reader.verify().unwrap();
            assert_eq!(report.entries, (DEPTH + 1) as u64);
            assert_eq!(report.files, 1);

            let listed = reader.list().unwrap();
            assert_eq!(listed.len(), DEPTH + 1);
            assert_eq!(listed.last().unwrap().path, components);

            #[cfg(feature = "native")]
            {
                let survey = reader.survey_damage().unwrap();
                assert!(survey.is_intact());
                assert_eq!(survey.files, 1);
                assert_eq!(survey.entries, (DEPTH + 1) as u64);

                let dir = tempfile::tempdir().unwrap();
                let extracted = dir.path().join("extracted");
                let extracted_report = reader.extract_tree(&extracted).unwrap();
                assert_eq!(extracted_report.files, 1);
                assert_eq!(extracted_report.entries, (DEPTH + 1) as u64);
                let mut leaf = extracted;
                for part in &components {
                    leaf.push(std::str::from_utf8(part).unwrap());
                }
                assert_eq!(std::fs::read(&leaf).unwrap(), b"deep-1mib-ok");

                let archive_path = dir.path().join("deep.sac");
                let mut bulk_store =
                    sac::v1::NativeStore::create_live(&archive_path, [7u8; 16]).unwrap();
                let mut bulk = ArchiveBuilder::bulk(&mut bulk_store, Limits::default()).unwrap();
                bulk.add_file(&components, b"deep-bulk-ok").unwrap();
                let bulk_snapshot = bulk.finish().unwrap();
                bulk_store.publish(bulk_snapshot).unwrap();
                let bulk_reader =
                    ArchiveReader::open(&bulk_store, bulk_snapshot, Limits::default()).unwrap();
                assert_eq!(bulk_reader.verify().unwrap().files, 1);
                let sealed =
                    sac::v1::pack_snapshot(&bulk_store, bulk_snapshot, Vec::new()).unwrap();
                let sealed_store = MemoryStore::from_bytes(sealed).unwrap();
                sealed_store.validate().unwrap();
                let native_out = dir.path().join("native-extracted");
                assert_eq!(bulk_reader.extract_tree(&native_out).unwrap().files, 1);
                drop(bulk_reader);
                drop(bulk_store);
                let native_reader = sac::v1::NativeReader::open(&archive_path).unwrap();
                native_reader
                    .validate_with_limits(&Limits::default())
                    .unwrap();
            }

            let dir_root = reader.directory_root();
            drop(reader);
            let mut editor =
                ArchiveBuilder::from_directory(&mut store, dir_root, Limits::default());
            editor.remove_file(&components).unwrap();
            let removed = editor.finish().unwrap();
            let after = ArchiveReader::open(&store, removed, Limits::default()).unwrap();
            assert_eq!(after.verify().unwrap().files, 0);
        })
        .expect("spawn 1 MiB stack thread");
    handle.join().expect("deep tree overflowed 1 MiB stack");
}
