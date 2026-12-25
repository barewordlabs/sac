use super::read::ArchiveReader;
use super::*;
use std::path::{Path, PathBuf};

/// One entry of the extraction report.
#[derive(Clone, Debug)]
pub struct ExtractionEntry {
    /// Path in the archive.
    pub logical_path: ResourcePath,
    /// Path that was created. It differs if the host cannot use the original
    /// names.
    pub destination: Vec<String>,
    /// What the entry is.
    pub kind: EntryKind,
    /// BLAKE3 digest of a file's content.
    pub digest: Option<[u8; 32]>,
    /// Whether the created path differs from the original one.
    pub mapped: bool,
}
/// What an extraction created.
#[derive(Clone, Debug)]
pub struct ExtractionReport {
    /// Identity of the snapshot.
    pub snapshot_id: [u8; 32],
    /// Entries of all kinds.
    pub entries: u64,
    /// Regular files.
    pub files: u64,
    /// Sum of the file lengths.
    pub logical_bytes: u64,
    /// Entries that got another name.
    pub mapped_entries: u64,
    /// The report file, or the restored tree itself.
    pub report_path: PathBuf,
    /// Whether every stored byte was checked.
    pub physical_checked: bool,
    /// Whether the core relationships of all objects were checked.
    pub core_checked: bool,
    /// Whether an application profile was checked.
    pub profile_checked: bool,
}

#[cfg(all(feature = "native", any(unix, windows)))]
fn portable_name(key: &[u8]) -> bool {
    if key.is_empty() || key.len() > 200 || key.starts_with(b"sac-") || key.last() == Some(&b'.') {
        return false;
    }
    if !key
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'.' | b'_' | b'-'))
    {
        return false;
    }
    let base = key.split(|b| *b == b'.').next().unwrap_or_default();
    if matches!(base, b"con" | b"prn" | b"aux" | b"nul" | b"clock$") {
        return false;
    }
    if base.len() == 4
        && (base.starts_with(b"com") || base.starts_with(b"lpt"))
        && base[3].is_ascii_digit()
    {
        return false;
    }
    true
}

impl<'a, S: ObjectStore + ?Sized> ArchiveReader<'a, S> {
    /// Extract atomically into a previously absent destination directory.
    /// All raw names, link targets, metadata and checksums are retained in the
    /// sibling report. Links and stored executable permissions are not applied.
    pub fn extract(&self, destination: &Path) -> Result<ExtractionReport> {
        #[cfg(all(feature = "native", any(unix, windows)))]
        {
            native::extract(self, destination, native::Layout::Contained, None)
        }
        #[cfg(not(all(feature = "native", any(unix, windows))))]
        {
            let _ = destination;
            Err(Error::Unsupported(
                "extraction needs the `native` feature on Unix or Windows".into(),
            ))
        }
    }
    /// Restore the tree itself as a previously absent destination directory.
    ///
    /// Entries keep their recorded names. Symbolic links are created, and
    /// recorded `mode` permission bits and `mtime` are applied. The process
    /// file-creation mask applies, as it does to new files. Set-user-ID,
    /// set-group-ID and sticky bits are never applied, and a directory always
    /// stays accessible to its owner. No report file is written, and
    /// `report_path` names the destination.
    ///
    /// The archive is not changed to fit the host: a name the destination
    /// filesystem cannot hold, or two names it does not distinguish, is an
    /// `Unsupported` error and nothing is installed. `extract` handles such
    /// archives. A symbolic link target is restored as recorded and can name a
    /// path outside the tree. No entry is written through a link.
    pub fn extract_tree(&self, destination: &Path) -> Result<ExtractionReport> {
        #[cfg(all(feature = "native", any(unix, windows)))]
        {
            native::extract(self, destination, native::Layout::Tree, None)
        }
        #[cfg(not(all(feature = "native", any(unix, windows))))]
        {
            let _ = destination;
            Err(Error::Unsupported(
                "extraction needs the `native` feature on Unix or Windows".into(),
            ))
        }
    }
}

#[cfg(all(feature = "native", any(unix, windows)))]
impl<S: ObjectStore + ?Sized> ArchiveReader<'_, S> {
    /// Like [`extract`](Self::extract), without what `survey` lists as damaged.
    /// The survey must be of this snapshot; other damage is an error.
    pub fn extract_undamaged(
        &self,
        destination: &Path,
        survey: &DamageSurvey,
    ) -> Result<ExtractionReport> {
        native::extract(self, destination, native::Layout::Contained, Some(survey))
    }
    /// Like [`extract_tree`](Self::extract_tree), without what `survey` lists as
    /// damaged. The survey must be of this snapshot; other damage is an error.
    pub fn extract_tree_undamaged(
        &self,
        destination: &Path,
        survey: &DamageSurvey,
    ) -> Result<ExtractionReport> {
        native::extract(self, destination, native::Layout::Tree, Some(survey))
    }
}

#[cfg(all(feature = "native", any(unix, windows)))]
mod native {
    use super::super::host::{self, Directory, NameProblem};
    use super::super::pages::EntryView;
    use super::super::read::BorrowedPath;
    use super::*;
    use crate::v1::cbor_view;
    use std::fs::File;
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    static NONCE: AtomicU64 = AtomicU64::new(1);

    /// `Contained` is `content/` plus `report.cbor` with host-neutral names.
    /// `Tree` is the recorded tree itself.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Layout {
        Contained,
        Tree,
    }

    pub fn extract<S: ObjectStore + ?Sized>(
        reader: &ArchiveReader<'_, S>,
        destination: &Path,
        layout: Layout,
        survey: Option<&DamageSurvey>,
    ) -> Result<ExtractionReport> {
        let parent_path = destination
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = destination
            .file_name()
            .ok_or_else(|| corrupt("extraction destination needs a final component"))?;
        if name == "." || name == ".." {
            return Err(corrupt("invalid extraction destination"));
        }
        // Every limit on entries, logical bytes and depth is checked before the
        // first directory is created. Shared subtrees expand a small archive
        // into many entries; that expansion must not become filesystem work.
        let mut budget = Budget::new(reader.limits.clone());
        let mut counting = Budget::new(reader.limits.clone());
        counting.start = budget.start;
        let mut entries = 0u64;
        let mut logical = 0u64;
        visit(
            reader,
            survey,
            &mut counting,
            true,
            &mut |path, entry, budget| {
                check_layout_path(path, layout, budget)?;
                entries = entries
                    .checked_add(1)
                    .ok_or(Error::Limit("output entries"))?;
                let [_, kind, _, value] = entry.fields()?;
                if kind.uint()? == 0 {
                    let length = value.fields::<3>()?[0].uint()?;
                    logical = logical
                        .checked_add(length)
                        .ok_or(Error::Limit("output logical bytes"))?;
                    if logical > budget.limits.max_temp_bytes {
                        return Err(Error::Limit("staged output bytes"));
                    }
                }
                Ok(())
            },
        )?;
        let parent = Directory::open(parent_path)?;
        let stage_name = make_stage(&parent)?;
        let target = StageTarget {
            stage_name: &stage_name,
            destination_name: name,
            destination,
            layout,
            survey,
            entries,
            logical,
        };
        let result = extract_stage(reader, &parent, &target, &mut budget);
        if result.is_err() {
            let _ = parent.remove_all(&stage_name);
        }
        result
    }
    /// Visit all entries, or those that a survey found intact.
    fn visit<S: ObjectStore + ?Sized>(
        reader: &ArchiveReader<'_, S>,
        survey: Option<&DamageSurvey>,
        budget: &mut Budget,
        reserve: bool,
        visitor: &mut impl FnMut(&BorrowedPath, EntryView<'_>, &mut Budget) -> Result<()>,
    ) -> Result<()> {
        match survey {
            Some(survey) => reader.visit_undamaged(survey, budget, reserve, visitor),
            None => reader.visit_views_with_budget(budget, reserve, visitor),
        }
    }
    fn check_layout_path(path: &BorrowedPath, layout: Layout, budget: &Budget) -> Result<()> {
        budget.depth(path.len())?;
        let mut bytes = 0usize;
        for part in path.iter() {
            // Mapped non-portable components have fixed ASCII length 68 ("sac-" + 64 hex chars).
            let part_len = match layout {
                Layout::Tree => part.len(),
                Layout::Contained => {
                    if portable_name(part) {
                        part.len()
                    } else {
                        68
                    }
                }
            };
            if part_len > 255 {
                return Err(Error::Limit("destination path length"));
            }
            bytes = bytes
                .checked_add(part_len + 1)
                .ok_or(Error::Limit("destination path length"))?;
        }
        if bytes > 4096 {
            return Err(Error::Limit("destination path length"));
        }
        budget.memory(bytes.saturating_mul(4))
    }
    fn make_stage(parent: &Directory) -> Result<String> {
        for _ in 0..32 {
            let nonce = NONCE.fetch_add(1, Ordering::Relaxed);
            let time = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let text = format!("{}-{time}-{nonce}", std::process::id());
            let name = format!(
                ".sac-extract-{}",
                &blake3::hash(text.as_bytes()).to_hex()[..24]
            );
            match parent.create(name.as_bytes()) {
                Ok(()) => return Ok(name),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Err(Error::Busy)
    }
    fn create_dir(parent: &Directory, name: &[u8]) -> Result<Directory> {
        parent.create(name)?;
        parent.child(name)
    }
    fn descend(root: &Directory, components: &[Vec<u8>]) -> Result<Directory> {
        let mut current = root.try_clone()?;
        for name in components {
            current = current.child(name)?;
        }
        Ok(current)
    }
    /// Whether a link names a directory of the archive. Windows distinguishes
    /// both kinds of links, and other systems ignore this.
    fn names_directory<S: ObjectStore + ?Sized>(
        reader: &ArchiveReader<'_, S>,
        link: &BorrowedPath,
        target: &[u8],
    ) -> Result<bool> {
        if cfg!(not(windows)) || target.first() == Some(&b'/') {
            return Ok(false);
        }
        let mut path: Vec<Vec<u8>> = (0..link.len() - 1)
            .map(|i| link.component(i).to_vec())
            .collect();
        for part in target.split(|byte| *byte == b'/') {
            match part {
                b"" | b"." => (),
                b".." => {
                    if path.pop().is_none() {
                        return Ok(false);
                    }
                }
                name => path.push(name.to_vec()),
            }
        }
        if path.is_empty() {
            return Ok(true);
        }
        Ok(matches!(
            reader.lookup(&path)?,
            Lookup::Found { entry, .. } if entry.kind == EntryKind::Directory
        ))
    }
    struct MetadataAttrs<'a> {
        mode: Option<u32>,
        modified: Option<SystemTime>,
        digest: Option<&'a [u8]>,
    }

    /// Recorded permission bits, modification time, and optional whole-resource
    /// digest parsed directly from the borrowed CBOR metadata map without allocation.
    fn metadata_attrs(metadata: cbor_view::Item<'_>) -> Result<MetadataAttrs<'_>> {
        let mut attrs = MetadataAttrs {
            mode: None,
            modified: None,
            digest: None,
        };
        let Ok(pairs) = metadata.map() else {
            return Ok(attrs);
        };
        for pair in pairs {
            let (key, value) = pair?;
            let Ok(key) = key.text() else {
                continue;
            };
            match key {
                "mode" => {
                    if let Ok(bits) = value.uint() {
                        attrs.mode = Some(bits as u32 & 0o777);
                    }
                }
                "mtime" => {
                    if let Ok([sec, nsec]) = value.fields::<2>()
                        && let (Ok((negative, arg)), Ok(nanoseconds)) = (sec.integer(), nsec.uint())
                    {
                        attrs.modified = if negative {
                            arg.checked_add(1)
                                .and_then(|s| UNIX_EPOCH.checked_sub(Duration::from_secs(s)))
                                .and_then(|t| t.checked_add(Duration::from_nanos(nanoseconds)))
                        } else {
                            UNIX_EPOCH.checked_add(Duration::new(arg, nanoseconds as u32))
                        };
                    }
                }
                "byte_digest" => {
                    attrs.digest = Some(value.bytes()?);
                }
                _ => {}
            }
        }
        Ok(attrs)
    }
    /// Maximum open directory file descriptors kept cached on the traversal
    /// stack so deep trees (up to 256 levels) never exhaust low FD limits
    /// (such as macOS's default 256 soft limit).
    const MAX_OPEN_DIRS: usize = 64;

    /// A restored directory whose entries are not all in place yet.
    struct OpenDirectory {
        depth: usize,
        path: Vec<Vec<u8>>,
        handle: Option<Directory>,
        mode: u32,
        modified: Option<SystemTime>,
    }
    impl OpenDirectory {
        fn finish(self, root: &Directory) -> Result<()> {
            let dir = match self.handle {
                Some(handle) => handle,
                None => descend(root, &self.path)?,
            };
            dir.finish(self.mode, self.modified)
        }
    }

    fn map_tree_err<T>(result: Result<T>) -> Result<T> {
        result.map_err(|error| match error {
            Error::Io(io) => unrepresentable(io),
            other => other,
        })
    }

    /// Map the component at `prefix_len - 1` (1-indexed prefix of `path`) into
    /// either a borrowed portable ASCII name or an owned `sac-<hex>` hash.
    fn map_component_prefix<'a>(
        path: &'a BorrowedPath,
        prefix_len: usize,
        hash_scratch: &mut Vec<u8>,
    ) -> std::borrow::Cow<'a, str> {
        let key = path.component(prefix_len - 1);
        if portable_name(key) {
            std::borrow::Cow::Borrowed(std::str::from_utf8(key).expect("ASCII checked"))
        } else {
            hash_scratch.clear();
            cbor::write_head(4, prefix_len as u64, hash_scratch);
            for idx in 0..prefix_len {
                let comp = path.component(idx);
                cbor::write_head(2, comp.len() as u64, hash_scratch);
                hash_scratch.extend_from_slice(comp);
            }
            let mut h = blake3::Hasher::new();
            h.update(b"SAC1/extract-name\0");
            h.update(hash_scratch);
            std::borrow::Cow::Owned(format!("sac-{}", h.finalize().to_hex()))
        }
    }

    struct ContainedDir {
        raw: Vec<u8>,
        mapped: String,
        handle: Option<Directory>,
    }

    struct StageTarget<'a> {
        stage_name: &'a str,
        destination_name: &'a std::ffi::OsStr,
        destination: &'a Path,
        layout: Layout,
        survey: Option<&'a DamageSurvey>,
        entries: u64,
        logical: u64,
    }

    fn extract_stage<S: ObjectStore + ?Sized>(
        reader: &ArchiveReader<'_, S>,
        parent: &Directory,
        target: &StageTarget<'_>,
        budget: &mut Budget,
    ) -> Result<ExtractionReport> {
        let &StageTarget {
            stage_name,
            destination_name,
            destination,
            layout,
            survey,
            entries,
            logical,
        } = target;
        let stage = parent.child(stage_name.as_bytes())?;
        let mut temporary = 0u64;
        let content = create_dir(&stage, b"content")?;
        let mut result = ExtractionReport {
            snapshot_id: reader.snapshot.hash.0,
            entries,
            files: 0,
            logical_bytes: logical,
            mapped_entries: 0,
            report_path: match layout {
                Layout::Contained => destination.join("report.cbor"),
                Layout::Tree => destination.to_path_buf(),
            },
            physical_checked: false,
            core_checked: false,
            profile_checked: false,
        };
        if layout == Layout::Tree {
            let mask = stage.creation_mask()?;
            let mut open: Vec<OpenDirectory> = Vec::new();
            let mut open_fds = 0usize;
            visit(reader, survey, budget, false, &mut |path, entry, budget| {
                while open.last().is_some_and(|d| d.depth >= path.len()) {
                    let closing = open.pop().unwrap();
                    if closing.handle.is_some() {
                        open_fds -= 1;
                    }
                    closing.finish(&content)?;
                }
                let fallback_parent;
                let parent_ref: &Directory = match open.last() {
                    Some(directory) => match directory.handle.as_ref() {
                        Some(handle) => handle,
                        None => {
                            fallback_parent = descend(&content, &directory.path)?;
                            &fallback_parent
                        }
                    },
                    None => &content,
                };
                let [_, kind, metadata, value] = entry.fields()?;
                let name = path.last();
                let MetadataAttrs {
                    mode,
                    modified,
                    digest: declared_digest,
                } = metadata_attrs(metadata)?;
                match kind.uint()? {
                    1 => {
                        map_tree_err(parent_ref.create(name).map_err(Error::from))?;
                        let handle = if open_fds < MAX_OPEN_DIRS {
                            open_fds += 1;
                            Some(parent_ref.child(name)?)
                        } else {
                            None
                        };
                        open.push(OpenDirectory {
                            depth: path.len(),
                            path: if handle.is_some() {
                                Vec::new()
                            } else {
                                path.to_resource_path()
                            },
                            handle,
                            mode: (mode.unwrap_or(0o777) & mask) | 0o700,
                            modified,
                        });
                    }
                    2 => {
                        let target = value.bytes()?;
                        let directory = names_directory(reader, path, target)?;
                        map_tree_err(parent_ref.create_link(name, target, directory))?;
                    }
                    0 => {
                        let length = value.fields::<3>()?[0].uint()?;
                        charge(
                            &mut temporary,
                            length,
                            budget.limits.max_temp_bytes,
                            "staged output bytes",
                        )?;
                        let mut file = map_tree_err(parent_ref.create_file(name))?;
                        if let Some(expected) = declared_digest {
                            let mut output = HashWriter {
                                file,
                                hash: blake3::Hasher::new(),
                            };
                            reader.read_entry_view(entry, 0, length, &mut output, budget)?;
                            if expected != output.hash.finalize().as_bytes() {
                                return Err(corrupt("whole-resource digest mismatch"));
                            }
                            file = output.file;
                        } else {
                            reader.read_entry_view(entry, 0, length, &mut file, budget)?;
                        }
                        host::finish_file(&file, mode.unwrap_or(0o666) & mask, modified)?;
                        result.files += 1;
                    }
                    _ => return Err(corrupt("directory type")),
                }
                budget.time()
            })?;
            while let Some(directory) = open.pop() {
                directory.finish(&content)?;
            }
            content.finish((0o777 & mask) | 0o700, None)?;
            stage.barrier()?;
            stage.install("content", parent, destination_name)?;
            // The stage is empty and private. Failing to remove it must not
            // report an installed tree as an error.
            let _ = parent.remove_empty(stage_name);
            parent.barrier()?;
            return Ok(result);
        }
        let report_raw = stage.create_file(b"report.cbor")?;
        let mut report_file = std::io::BufWriter::with_capacity(64 * 1024, report_raw);
        report_file.write_all(&[0x84])?;
        report_file.write_all(&cbor::encode(&Value::Text("sac.extract-report.v1".into())))?;
        report_file.write_all(&cbor::encode(&Value::Bytes(
            reader.snapshot.hash.0.to_vec(),
        )))?;
        report_file.write_all(&cbor::encode(&uint(entries)))?;
        write_array_head(&mut report_file, entries)?;
        let mut report_bytes = 0u64;
        let mut dir_stack: Vec<ContainedDir> = Vec::new();
        let mut open_fds = 0usize;
        let mut hash_scratch = Vec::with_capacity(256);
        let mut row_buf = Vec::with_capacity(512);
        visit(reader, survey, budget, false, &mut |path, entry, budget| {
            let [_, kind_item, metadata, value] = entry.fields()?;
            let kind_u64 = kind_item.uint()?;
            let declared_digest = metadata_attrs(metadata)?.digest;
            // Keep dir_stack synced to the parent prefix of `path`.
            let parent_len = path.len() - 1;
            let common = dir_stack
                .iter()
                .enumerate()
                .take(parent_len)
                .take_while(|(idx, d)| d.raw.as_slice() == path.component(*idx))
                .count();
            while dir_stack.len() > common {
                if dir_stack.pop().unwrap().handle.is_some() {
                    open_fds -= 1;
                }
            }
            let mapped_leaf = map_component_prefix(path, path.len(), &mut hash_scratch);
            let mut extra_mapped: Vec<String> = Vec::new();
            for idx in dir_stack.len()..parent_len {
                extra_mapped
                    .push(map_component_prefix(path, idx + 1, &mut hash_scratch).into_owned());
            }
            let fallback_parent;
            let parent_ref: &Directory = if parent_len == 0 {
                &content
            } else if dir_stack.len() == parent_len
                && let Some(handle) = dir_stack.last().and_then(|d| d.handle.as_ref())
            {
                handle
            } else {
                let mut ancestors: Vec<Vec<u8>> = Vec::with_capacity(parent_len);
                for ancestor in &dir_stack {
                    ancestors.push(ancestor.mapped.as_bytes().to_vec());
                }
                for ancestor in &extra_mapped {
                    ancestors.push(ancestor.as_bytes().to_vec());
                }
                fallback_parent = descend(&content, &ancestors)?;
                &fallback_parent
            };
            let name = mapped_leaf.as_ref();
            let (digest, link_target): (Option<[u8; 32]>, Option<&[u8]>) = match kind_u64 {
                1 => {
                    parent_ref.create(name.as_bytes())?;
                    let handle = if open_fds < MAX_OPEN_DIRS {
                        open_fds += 1;
                        Some(parent_ref.child(name.as_bytes())?)
                    } else {
                        None
                    };
                    if dir_stack.len() == parent_len {
                        dir_stack.push(ContainedDir {
                            raw: path.last().to_vec(),
                            mapped: name.to_owned(),
                            handle,
                        });
                    }
                    (None, None)
                }
                2 => (None, Some(value.bytes()?)),
                0 => {
                    let length = value.fields::<3>()?[0].uint()?;
                    charge(
                        &mut temporary,
                        length,
                        budget.limits.max_temp_bytes,
                        "staged output bytes",
                    )?;
                    let mut output = HashWriter {
                        file: parent_ref.create_file(name.as_bytes())?,
                        hash: blake3::Hasher::new(),
                    };
                    reader.read_entry_view(entry, 0, length, &mut output, budget)?;
                    let digest = *output.hash.finalize().as_bytes();
                    if let Some(expected) = declared_digest
                        && expected != digest
                    {
                        return Err(corrupt("whole-resource digest mismatch"));
                    }
                    host::flush(&output.file)?;
                    result.files += 1;
                    (Some(digest), None)
                }
                _ => return Err(corrupt("directory type")),
            };
            let mapped_component = |idx: usize| -> &str {
                if idx + 1 == path.len() {
                    name
                } else if idx < dir_stack.len() {
                    dir_stack[idx].mapped.as_str()
                } else {
                    extra_mapped[idx - dir_stack.len()].as_str()
                }
            };
            let was_mapped =
                (0..path.len()).any(|idx| path.component(idx) != mapped_component(idx).as_bytes());
            if was_mapped {
                result.mapped_entries += 1;
            }
            // Encode the deterministic CBOR report row directly into `row_buf`
            // without building an intermediate owned `Value` tree.
            row_buf.clear();
            cbor::write_head(4, 7, &mut row_buf);
            cbor::write_head(4, path.len() as u64, &mut row_buf);
            for comp in path.iter() {
                cbor::write_head(2, comp.len() as u64, &mut row_buf);
                row_buf.extend_from_slice(comp);
            }
            cbor::write_head(4, path.len() as u64, &mut row_buf);
            for idx in 0..path.len() {
                let comp = mapped_component(idx);
                cbor::write_head(3, comp.len() as u64, &mut row_buf);
                row_buf.extend_from_slice(comp.as_bytes());
            }
            cbor::write_head(0, kind_u64, &mut row_buf);
            row_buf.extend_from_slice(metadata.encoded());
            match link_target {
                Some(target) => {
                    cbor::write_head(2, target.len() as u64, &mut row_buf);
                    row_buf.extend_from_slice(target);
                }
                None => row_buf.push(0xf6),
            }
            match digest {
                Some(d) => {
                    cbor::write_head(2, d.len() as u64, &mut row_buf);
                    row_buf.extend_from_slice(&d);
                }
                None => row_buf.push(0xf6),
            }
            row_buf.push(if was_mapped { 0xf5 } else { 0xf4 });
            charge(
                &mut report_bytes,
                row_buf.len() as u64,
                budget.limits.max_temp_bytes.saturating_sub(temporary),
                "extraction report bytes",
            )?;
            report_file.write_all(&row_buf)?;
            budget.time()?;
            Ok(())
        })?;
        dir_stack.clear();
        report_file.flush()?;
        let report_raw = report_file.into_inner().map_err(|e| e.into_error())?;
        host::flush(&report_raw)?;
        drop(report_raw);
        content.flush_tree()?;
        stage.barrier()?;
        parent.install(stage_name, parent, destination_name)?;
        parent.barrier()?;
        Ok(result)
    }
    /// A recorded name the destination filesystem refused as a placeholder.
    fn unrepresentable(error: std::io::Error) -> Error {
        let problem = match host::name_problem(&error) {
            Some(NameProblem::Same) => {
                "two entry names are the same name on the destination filesystem"
            }
            Some(NameProblem::Invalid) => {
                "an entry name cannot be stored on the destination filesystem"
            }
            None => return error.into(),
        };
        Error::Unsupported(format!(
            "{problem}; use the contained extraction, which maps such names"
        ))
    }
    fn write_array_head(out: &mut impl Write, n: u64) -> Result<()> {
        if n < 24 {
            out.write_all(&[0x80 | n as u8])?;
        } else if n <= 255 {
            out.write_all(&[0x98, n as u8])?;
        } else if n <= 65535 {
            out.write_all(&[0x99])?;
            out.write_all(&(n as u16).to_be_bytes())?;
        } else if n <= u32::MAX as u64 {
            out.write_all(&[0x9a])?;
            out.write_all(&(n as u32).to_be_bytes())?;
        } else {
            out.write_all(&[0x9b])?;
            out.write_all(&n.to_be_bytes())?;
        }
        Ok(())
    }
    struct HashWriter {
        file: File,
        hash: blake3::Hasher,
    }
    impl Write for HashWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let n = self.file.write(bytes)?;
            self.hash.update(&bytes[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.file.flush()
        }
    }
}
