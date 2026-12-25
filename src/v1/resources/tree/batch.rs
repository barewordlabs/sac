use super::*;
use crate::v1::validate_core_object;

/// An incremental batch is deliberately small: callers flush between batches.
const MAX_FILE_BATCH: usize = 512;
type Edit = (ResourcePath, u64, ObjectRef, Value);
/// The file that an edit leaves at its path.
struct FileValue {
    length: u64,
    data: FileData,
    metadata: Value,
}
/// `None` removes the file or link. That nothing is there is no error.
type FileEdit = (ResourcePath, Option<FileValue>);
type Page = (Vec<u8>, ObjectRef);
type Pages = Vec<Page>;

// Metadata can encode compactly while owning many Value slots. Account those
// capacities before cloning a batch; serialized byte counts alone cannot bound
// arrays of small integers or cached map-key encodings.
fn metadata_memory(value: &Value, depth: usize, maximum: usize) -> Result<usize> {
    if depth > cbor::MAX_DEPTH {
        return Err(Error::Limit("CBOR depth"));
    }
    let mut bytes = match value {
        Value::Bytes(bytes) => bytes.capacity(),
        Value::Text(text) => text.capacity(),
        Value::Array(values) => values
            .capacity()
            .checked_mul(std::mem::size_of::<Value>())
            .ok_or(Error::Limit("resident memory"))?,
        Value::Map(entries) => entries
            .capacity()
            .checked_mul(std::mem::size_of::<cbor::MapEntry>())
            .ok_or(Error::Limit("resident memory"))?,
        _ => 0,
    };
    if bytes > maximum {
        return Err(Error::Limit("resident memory"));
    }
    match value {
        Value::Array(values) => {
            for value in values {
                bytes += metadata_memory(value, depth + 1, maximum - bytes)?;
            }
        }
        Value::Map(entries) => {
            for entry in entries {
                bytes = bytes
                    .checked_add(entry.key_bytes.capacity())
                    .filter(|n| *n <= maximum)
                    .ok_or(Error::Limit("resident memory"))?;
                bytes += metadata_memory(&entry.key, depth + 1, maximum - bytes)?;
                bytes += metadata_memory(&entry.value, depth + 1, maximum - bytes)?;
            }
        }
        _ => {}
    }
    Ok(bytes)
}

impl<S: ObjectStore + ?Sized> ArchiveBuilder<'_, S> {
    /// Apply at most 512 sorted, unique extent-file replacements together.
    ///
    /// Paths use bytewise component order. A file path cannot be an ancestor of
    /// another edit. Missing parent directories are created; existing parent
    /// metadata is retained. Extent roots receive the same checks as
    /// `set_extent_file`; callers still validate their complete extent graphs.
    /// Each touched directory page is written at most once, and untouched pages
    /// retain their physical references. Pages that split may have a different
    /// valid grouping from repeated single-file updates. Without splits the
    /// resulting canonical root is identical. The builder root and accounting
    /// change only on success; failed writes can leave unreachable objects in
    /// the append-only store, just like the other incremental editing methods.
    pub fn set_extent_files_batch(&mut self, edits: &[Edit]) -> Result<()> {
        self.apply_file_batch(edits.iter().map(|(path, length, root, metadata)| {
            let contents = FileContents::Extents {
                length: *length,
                root: *root,
            };
            (path, Some((contents, metadata)))
        }))
        .map(drop)
    }

    /// Apply at most 512 sorted, unique file replacements, mixing inline data
    /// and shared extent roots. This has the same path, page-reuse, admission,
    /// operation-limit and failure-atomicity contract as `set_extent_files_batch`.
    /// Inline values are bounded by `INLINE_LIMIT`; no existing byte object is
    /// rewritten. The caller validates complete shared extent graphs before
    /// publication. Only touched directory routes are fetched and rewritten.
    pub fn set_files_batch(
        &mut self,
        edits: &[(ResourcePath, FileContents<'_>, Value)],
    ) -> Result<()> {
        self.apply_file_batch(
            edits
                .iter()
                .map(|(path, contents, metadata)| (path, Some((*contents, metadata)))),
        )
        .map(drop)
    }

    /// Remove at most 512 files or links together, and return how many there
    /// were. Paths have the order and the limits of `set_files_batch`; a path
    /// that names nothing is skipped. A directory stays, also when it becomes
    /// empty, and naming one is an error.
    ///
    /// Each touched directory page is written at most once. Pages that become
    /// empty leave the tree, and one that keeps few entries joins its neighbor.
    pub fn remove_files_batch(&mut self, paths: &[ResourcePath]) -> Result<u64> {
        self.apply_file_batch(paths.iter().map(|path| (path, None)))
    }

    /// Returns the number of removed entries.
    pub(crate) fn apply_file_batch<'e>(
        &mut self,
        edits: impl ExactSizeIterator<Item = (&'e ResourcePath, Option<(FileContents<'e>, &'e Value)>)>,
    ) -> Result<u64> {
        #[cfg(feature = "native")]
        if self.bulk.is_some() {
            return Err(Error::Unsupported(
                "bulk construction cannot replace files".into(),
            ));
        }
        if edits.len() > MAX_FILE_BATCH {
            return Err(Error::Limit("file batch entries"));
        }
        if edits.len() == 0 {
            return Ok(0);
        }
        let mut budget = Budget::new(self.limits.clone());
        budget.directory_write_limit = self.page_limit;
        let mut retained = 0usize;
        let mut prepared = Vec::with_capacity(edits.len());
        let mut next_entries = self.entries;
        let mut next_logical = self.logical;
        let mut previous: Option<&ResourcePath> = None;
        for (path, file) in edits {
            validate_path(path, &self.limits)?;
            if previous.is_some_and(|prior| prior >= path || path.starts_with(prior)) {
                return Err(corrupt(
                    "file batch paths must be sorted, unique and nonoverlapping",
                ));
            }
            previous = Some(path);
            let Some((contents, metadata)) = file else {
                retained = retained
                    .checked_add(path.iter().map(|p| p.len() + 32).sum::<usize>())
                    .ok_or(Error::Limit("resident memory"))?;
                budget.memory(retained)?;
                prepared.push((path.clone(), None));
                continue;
            };
            let length = match contents {
                FileContents::Inline(bytes) => {
                    if bytes.len() > INLINE_LIMIT {
                        return Err(Error::Limit("inline file bytes"));
                    }
                    bytes.len() as u64
                }
                FileContents::Extents { length, .. } => {
                    if length == 0 {
                        return Err(corrupt("extent file must be nonempty"));
                    }
                    length
                }
            };
            next_entries = next_entries
                .checked_add(1)
                .ok_or(Error::Limit("input entries"))?;
            next_logical = next_logical
                .checked_add(length)
                .ok_or(Error::Limit("logical input bytes"))?;
            if next_entries > self.limits.max_entries
                || length > self.limits.max_file_bytes
                || next_logical > self.limits.max_logical_bytes
            {
                return Err(Error::Limit("logical input bytes"));
            }
            let metadata_bytes = metadata_memory(
                metadata,
                0,
                self.limits.max_memory_bytes.saturating_sub(retained) / 3,
            )?;
            retained = retained
                .checked_add(
                    metadata_bytes
                        .checked_mul(3)
                        .ok_or(Error::Limit("resident memory"))?,
                )
                .ok_or(Error::Limit("resident memory"))?;
            budget.memory(retained)?;
            let data = match contents {
                FileContents::Inline(bytes) => {
                    retained = retained
                        .checked_add(bytes.len().saturating_mul(3))
                        .ok_or(Error::Limit("resident memory"))?;
                    budget.memory(retained)?;
                    if declared_digests(metadata).next().is_some() {
                        check_declared_digest(metadata, blake3::hash(bytes).as_bytes())?;
                    }
                    FileData::Inline(bytes.to_vec())
                }
                FileContents::Extents { root, .. } => {
                    let object = batch_get(self.store, root, &mut budget, retained)?;
                    if object.version != 1 || !matches!(object.kind, 5 | 6) {
                        return Err(corrupt("expected extent tree"));
                    }
                    validate_core_object(&object)?;
                    FileData::Extents(root)
                }
            };
            let entry = Entry {
                name: path.last().unwrap().clone(),
                metadata: metadata.clone(),
                data: EntryData::File {
                    length,
                    data: data.clone(),
                },
            };
            let (value, children) = encode_leaf(&[entry]);
            let encoded = cbor::encode(&value);
            let checked = CanonicalObject {
                kind: 3,
                version: 1,
                bytes: encoded,
                children,
            };
            validate_core_object(&checked)?;
            if checked.canonical_len() > self.page_limit {
                return Err(Error::Limit("directory entry too large for writer target"));
            }
            retained = retained
                .checked_add(checked.canonical_len().saturating_mul(3))
                .and_then(|n| n.checked_add(path.iter().map(|p| p.len() + 32).sum::<usize>()))
                .ok_or(Error::Limit("resident memory"))?;
            budget.memory(retained)?;
            prepared.push((
                path.clone(),
                Some(FileValue {
                    length,
                    data,
                    metadata: metadata.clone(),
                }),
            ));
        }
        let removed = self.commit_batch(&prepared, &mut budget, retained)?;
        self.entries = next_entries;
        self.logical = next_logical;
        Ok(removed)
    }

    fn commit_batch(
        &mut self,
        edits: &[FileEdit],
        budget: &mut Budget,
        retained: usize,
    ) -> Result<u64> {
        if self.root.is_none() && edits.iter().all(|(_, file)| file.is_none()) {
            return Ok(0);
        }
        let mut batch = Batch {
            store: &mut *self.store,
            budget,
            removed: 0,
        };
        let root = batch.directory(self.root, edits, 0, retained)?;
        let removed = batch.removed;
        self.root = Some(root);
        Ok(removed)
    }

    /// Flat, sorted file replacements and removals (`None`) for the native
    /// memtable. Build file descriptors first, then rewrite each touched
    /// directory page once.
    #[cfg(feature = "native")]
    pub(crate) fn edit_root_files_batch(&mut self, edits: &[(&[u8], Option<&[u8]>)]) -> Result<()> {
        if edits.is_empty() {
            return Ok(());
        }
        if edits.len() > MAX_FILE_BATCH {
            return Err(Error::Limit("file batch entries"));
        }
        let mut budget = Budget::new(self.limits.clone());
        budget.directory_write_limit = self.page_limit;
        let mut retained = 0usize;
        let mut logical = self.logical;
        let puts = edits.iter().filter(|(_, bytes)| bytes.is_some()).count();
        let entries = self
            .entries
            .checked_add(puts as u64)
            .ok_or(Error::Limit("input entries"))?;
        if entries > self.limits.max_entries {
            return Err(Error::Limit("input entries"));
        }
        for (i, (name, bytes)) in edits.iter().enumerate() {
            check_key(name)?;
            if i > 0 && edits[i - 1].0 >= *name {
                return Err(corrupt("file batch keys must be sorted and unique"));
            }
            let length = bytes.map_or(0, <[u8]>::len);
            if length as u64 > self.limits.max_file_bytes {
                return Err(Error::Limit("file bytes"));
            }
            logical = logical
                .checked_add(length as u64)
                .ok_or(Error::Limit("logical input bytes"))?;
            if logical > self.limits.max_logical_bytes {
                return Err(Error::Limit("logical input bytes"));
            }
            retained = retained
                .checked_add(length.saturating_mul(4))
                .and_then(|n| n.checked_add(name.len().saturating_mul(4)))
                .and_then(|n| n.checked_add(if bytes.is_some() { 2048 } else { 128 }))
                .ok_or(Error::Limit("file batch memory"))?;
            budget.memory(retained)?;
        }
        let mut prepared = Vec::with_capacity(edits.len());
        for (name, bytes) in edits {
            let file = match bytes {
                None => None,
                Some(bytes) => {
                    let data = if bytes.len() <= self.inline_limit() {
                        FileData::Inline(bytes.to_vec())
                    } else {
                        let mut extents = ExtentAccumulator::new();
                        for chunk in bytes.chunks(self.chunk_size) {
                            extents.push_data(self.store, chunk)?;
                        }
                        FileData::Extents(extents.finish(self.store)?.unwrap())
                    };
                    Some(FileValue {
                        length: bytes.len() as u64,
                        data,
                        metadata: empty_metadata(),
                    })
                }
            };
            prepared.push((vec![name.to_vec()], file));
        }
        self.commit_batch(&prepared, &mut budget, retained)?;
        self.entries = entries;
        self.logical = logical;
        Ok(())
    }
}

fn batch_get<S: ObjectStore + ?Sized>(
    store: &S,
    root: ObjectRef,
    budget: &mut Budget,
    retained: usize,
) -> Result<std::sync::Arc<CanonicalObject>> {
    budget.memory(retained)?;
    let previous = budget.resident_overhead;
    budget.resident_overhead = previous
        .checked_add(retained)
        .ok_or(Error::Limit("resident memory"))?;
    let result = budget.get(store, root);
    budget.resident_overhead = previous;
    result
}

/// A subtree after a batch: pages of one height in key order.
///
/// Removals can leave no page at all, or a single page that is lower than the
/// subtree was, because a branch needs two children. Several pages always have
/// the height that the subtree had.
struct Forest {
    height: u64,
    pages: Pages,
}

/// The bounds that the parent of a page declares.
#[derive(Clone, Copy, Default)]
struct Bounds<'a> {
    height: Option<u64>,
    lower: Option<&'a [u8]>,
    upper: Option<&'a [u8]>,
}

/// A changed leaf that is not written yet, so that it can join a neighbor.
struct OpenLeaf {
    entries: Vec<Entry>,
    source: Option<ObjectRef>,
    limit: usize,
    /// Whether it lost entries. Other leaves never join, because an edit that
    /// only sets files gives the same pages as one edit after the other.
    shrunk: bool,
}
impl OpenLeaf {
    fn size(&self) -> usize {
        let (value, children) = encode_leaf(&self.entries);
        canonical_size(&value, &children)
    }
    fn sparse(&self) -> bool {
        self.shrunk && self.entries.len() < DIRECTORY_WRITE_ROWS / 4 && self.size() < self.limit / 4
    }
    /// Take the entries of the next leaf if both fill at most three quarters of
    /// one page, which leaves room for later insertions.
    fn absorb(&mut self, next: &mut Self) -> bool {
        if self.entries.len() + next.entries.len() > DIRECTORY_WRITE_ROWS / 4 * 3
            || self.size() + next.size() > self.limit.min(next.limit) / 4 * 3
        {
            return false;
        }
        self.entries.append(&mut next.entries);
        self.source = self.source.or(next.source);
        self.shrunk = true;
        true
    }
}

/// One batch on a persistent directory tree.
struct Batch<'a, S: ?Sized> {
    store: &'a mut S,
    budget: &'a mut Budget,
    removed: u64,
}

impl<S: ObjectStore + ?Sized> Batch<'_, S> {
    fn directory(
        &mut self,
        root: Option<ObjectRef>,
        edits: &[FileEdit],
        at: usize,
        retained: usize,
    ) -> Result<ObjectRef> {
        self.budget.depth(at)?;
        let Forest {
            mut height,
            mut pages,
        } = self.page(root, edits, at, Bounds::default(), retained)?;
        while pages.len() > 1 {
            height = height
                .checked_add(1)
                .ok_or(Error::Limit("directory tree height"))?;
            pages = emit_branches(self.store, height, &pages, self.budget, None)?;
        }
        match pages.pop() {
            Some((_, reference)) => Ok(reference),
            None => Ok(store_leaf(self.store, &[])?.1),
        }
    }

    /// Authenticate one page. Returns its size too, which is what the operation
    /// retains of it.
    fn read(&mut self, root: ObjectRef, retained: usize) -> Result<(DirectoryNode, usize)> {
        self.budget.edge()?;
        self.budget.memory(retained)?;
        let previous = self.budget.resident_overhead;
        self.budget.resident_overhead = previous
            .checked_add(retained)
            .ok_or(Error::Limit("resident memory"))?;
        let mut decoded = None;
        let result = self.budget.visit(self.store, root, &mut |object| {
            decoded = Some((directory_view(object)?, object.canonical_len()));
            Ok(())
        });
        self.budget.resident_overhead = previous;
        result?;
        decoded.ok_or_else(|| corrupt("directory page was not visited"))
    }

    fn retain(&self, retained: usize, size: usize) -> Result<usize> {
        let retained = retained
            .checked_add(size.saturating_mul(3))
            .ok_or(Error::Limit("resident memory"))?;
        self.budget.memory(retained)?;
        Ok(retained)
    }

    fn page(
        &mut self,
        root: Option<ObjectRef>,
        edits: &[FileEdit],
        at: usize,
        bounds: Bounds<'_>,
        retained: usize,
    ) -> Result<Forest> {
        let (node, size) = match root {
            Some(root) => self.read(root, retained)?,
            None => {
                self.budget.edge()?;
                (DirectoryNode::Leaf(Vec::new()), 0)
            }
        };
        let retained = self.retain(retained, size)?;
        match node {
            DirectoryNode::Leaf(entries) => {
                check_leaf(&entries, bounds)?;
                let last = entries.last().map_or_else(Vec::new, |e| e.name.clone());
                let pages = match self.leaf(root, entries, size, edits, at, retained)? {
                    Some(leaf) => self.emit(leaf)?,
                    None => root.map(|root| (last, root)).into_iter().collect(),
                };
                Ok(Forest { height: 0, pages })
            }
            DirectoryNode::Branch { height, fences } => {
                let root = root.ok_or_else(|| corrupt("directory branch without a page"))?;
                check_branch(height, &fences, bounds)?;
                if height == 1 {
                    self.leaves(root, &fences, edits, at, bounds, retained)
                } else {
                    self.branches(root, height, &fences, edits, at, bounds, retained)
                }
            }
        }
    }

    /// Apply edits to the entries of one leaf. `None` means that they change
    /// nothing in it.
    fn leaf(
        &mut self,
        root: Option<ObjectRef>,
        mut entries: Vec<Entry>,
        size: usize,
        edits: &[FileEdit],
        at: usize,
        retained: usize,
    ) -> Result<Option<OpenLeaf>> {
        let limit = if size > self.budget.directory_write_limit {
            leaf_write_limit(&entries, self.budget.directory_write_limit)
        } else {
            self.budget.directory_write_limit
        };
        let mut shrunk = false;
        for group in edits.chunk_by(|a, b| a.0[at] == b.0[at]) {
            let (path, file) = &group[0];
            let name = &path[at];
            let found = entries.binary_search_by(|e| e.name.cmp(name));
            let entry = if path.len() == at + 1 {
                match (file, found) {
                    (Some(file), _) => Entry {
                        name: name.clone(),
                        metadata: file.metadata.clone(),
                        data: EntryData::File {
                            length: file.length,
                            data: file.data.clone(),
                        },
                    },
                    (None, Err(_)) => continue,
                    (None, Ok(i)) => {
                        if matches!(entries[i].data, EntryData::Directory(_)) {
                            return Err(corrupt("a file batch does not remove directories"));
                        }
                        entries.remove(i);
                        self.removed += 1;
                        shrunk = true;
                        continue;
                    }
                }
            } else {
                let (child, metadata) = match found {
                    Ok(i) => match entries[i].data {
                        EntryData::Directory(child) => {
                            if let Some(root) = root {
                                self.budget.check_reference(root, child)?;
                            }
                            (Some(child), entries[i].metadata.clone())
                        }
                        _ => return Err(corrupt("path parent is not a directory")),
                    },
                    // Nothing below this name can be removed.
                    Err(_) if group.iter().all(|(_, file)| file.is_none()) => continue,
                    Err(_) => (None, empty_metadata()),
                };
                Entry {
                    name: name.clone(),
                    metadata,
                    data: EntryData::Directory(self.directory(child, group, at + 1, retained)?),
                }
            };
            match found {
                Ok(i) => entries[i] = entry,
                Err(i) => entries.insert(i, entry),
            }
        }
        if !shrunk && let Some(root) = root {
            let (value, children) = encode_leaf(&entries);
            let hash = CanonicalObject {
                kind: 3,
                version: 1,
                bytes: cbor::encode(&value),
                children,
            }
            .hash();
            if root.hash == hash {
                return Ok(None);
            }
        }
        Ok(Some(OpenLeaf {
            entries,
            source: root,
            limit,
            shrunk,
        }))
    }

    fn emit(&mut self, leaf: OpenLeaf) -> Result<Pages> {
        if leaf.entries.is_empty() {
            return Ok(Vec::new());
        }
        emit_leaves(
            self.store,
            &leaf.entries,
            self.budget,
            leaf.source,
            leaf.limit,
        )
    }

    /// Read an unchanged leaf in order to join it with a sparse neighbor.
    fn neighbor(
        &mut self,
        parent: ObjectRef,
        page: &Page,
        lower: Option<&[u8]>,
        retained: usize,
    ) -> Result<OpenLeaf> {
        self.budget.check_reference(parent, page.1)?;
        let (node, size) = self.read(page.1, retained)?;
        self.retain(retained, size)?;
        let DirectoryNode::Leaf(entries) = node else {
            return Err(corrupt("directory height mismatch"));
        };
        check_leaf(
            &entries,
            Bounds {
                height: Some(0),
                lower,
                upper: Some(&page.0),
            },
        )?;
        Ok(OpenLeaf {
            limit: leaf_write_limit(&entries, self.budget.directory_write_limit),
            entries,
            source: Some(page.1),
            shrunk: false,
        })
    }

    /// Edit the leaves below a branch of height one. At most one changed leaf
    /// is open at a time, so memory does not grow with the number of leaves.
    fn leaves(
        &mut self,
        root: ObjectRef,
        fences: &[Page],
        edits: &[FileEdit],
        at: usize,
        bounds: Bounds<'_>,
        retained: usize,
    ) -> Result<Forest> {
        let mut pages: Pages = Vec::with_capacity(fences.len() + edits.len());
        // The lower bound of the last page if this batch did not write it.
        let mut untouched: Option<Option<&[u8]>> = None;
        let mut open: Option<OpenLeaf> = None;
        let mut lower = bounds.lower;
        for (page, edits) in split_edits(fences, edits, at) {
            let mut changed = None;
            if !edits.is_empty() {
                self.budget.check_reference(root, page.1)?;
                let (node, size) = self.read(page.1, retained)?;
                let retained = self.retain(retained, size)?;
                let DirectoryNode::Leaf(entries) = node else {
                    return Err(corrupt("directory height mismatch"));
                };
                check_leaf(
                    &entries,
                    Bounds {
                        height: Some(0),
                        lower,
                        upper: Some(&page.0),
                    },
                )?;
                changed = self.leaf(Some(page.1), entries, size, edits, at, retained)?;
            }
            match changed {
                // A leaf without entries leaves the tree.
                Some(leaf) if leaf.entries.is_empty() => (),
                Some(mut leaf) => {
                    if let Some(mut previous) = open.take() {
                        if (previous.sparse() || leaf.sparse()) && previous.absorb(&mut leaf) {
                            leaf = previous;
                        } else {
                            pages.extend(self.emit(previous)?);
                        }
                    } else if let Some(before) = untouched
                        && leaf.sparse()
                    {
                        let page = pages.last().expect("the untouched page is the last one");
                        let mut previous = self.neighbor(root, page, before, retained)?;
                        if previous.absorb(&mut leaf) {
                            pages.pop();
                            leaf = previous;
                        }
                    }
                    untouched = None;
                    open = Some(leaf);
                }
                None => {
                    if let Some(mut leaf) = open.take() {
                        if leaf.sparse()
                            && leaf.absorb(&mut self.neighbor(root, page, lower, retained)?)
                        {
                            open = Some(leaf);
                            untouched = None;
                            lower = Some(&page.0);
                            continue;
                        }
                        pages.extend(self.emit(leaf)?);
                    }
                    pages.push(page.clone());
                    untouched = Some(lower);
                }
            }
            lower = Some(&page.0);
        }
        if let Some(leaf) = open {
            pages.extend(self.emit(leaf)?);
        }
        self.branch(root, 1, fences, pages)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "a branch, its inherited bounds and the edits below it"
    )]
    fn branches(
        &mut self,
        root: ObjectRef,
        height: u64,
        fences: &[Page],
        edits: &[FileEdit],
        at: usize,
        bounds: Bounds<'_>,
        retained: usize,
    ) -> Result<Forest> {
        let below = height - 1;
        let mut pages: Pages = Vec::with_capacity(fences.len() + edits.len());
        // A page that is too low for this branch and has no neighbor yet. There
        // are no pages before it.
        let mut low: Option<(u64, Page)> = None;
        let mut lower = bounds.lower;
        for (page, edits) in split_edits(fences, edits, at) {
            let mut forest = if edits.is_empty() {
                Forest {
                    height: below,
                    pages: vec![page.clone()],
                }
            } else {
                self.budget.check_reference(root, page.1)?;
                let bounds = Bounds {
                    height: Some(below),
                    lower,
                    upper: Some(&page.0),
                };
                self.page(Some(page.1), edits, at, bounds, retained)?
            };
            lower = Some(&page.0);
            if forest.pages.is_empty() {
                continue;
            }
            if let Some(before) = low.take() {
                let first = forest.pages.remove(0);
                let joined = self.join(before, (forest.height, first), retained)?;
                forest = Forest {
                    height: joined.height,
                    pages: [joined.pages, forest.pages].concat(),
                };
            } else if forest.height < below
                && let Some(last) = pages.pop()
            {
                let next = forest.pages.remove(0);
                forest = self.join((below, last), (forest.height, next), retained)?;
            }
            while forest.height < below && forest.pages.len() > 1 {
                forest.height += 1;
                forest.pages =
                    emit_branches(self.store, forest.height, &forest.pages, self.budget, None)?;
            }
            if forest.height < below {
                low = forest.pages.pop().map(|page| (forest.height, page));
            } else {
                pages.append(&mut forest.pages);
            }
        }
        match low {
            Some((height, page)) => Ok(Forest {
                height,
                pages: vec![page],
            }),
            None => self.branch(root, height, fences, pages),
        }
    }

    /// Write a branch over its new children, unless they are the old ones or
    /// too few.
    fn branch(
        &mut self,
        root: ObjectRef,
        height: u64,
        fences: &[Page],
        pages: Pages,
    ) -> Result<Forest> {
        if pages == fences {
            let last = fences.last().expect("a branch has children").0.clone();
            return Ok(Forest {
                height,
                pages: vec![(last, root)],
            });
        }
        if pages.len() < 2 {
            return Ok(Forest {
                height: height - 1,
                pages,
            });
        }
        Ok(Forest {
            height,
            pages: emit_branches(self.store, height, &pages, self.budget, Some(root))?,
        })
    }

    /// Put two neighboring subtrees together. The result is as high as the
    /// higher one. Only the pages at the edge where they meet are written again.
    fn join(&mut self, left: (u64, Page), right: (u64, Page), retained: usize) -> Result<Forest> {
        let height = left.0.max(right.0);
        if left.0 == right.0 {
            return Ok(Forest {
                height,
                pages: vec![left.1, right.1],
            });
        }
        let left_is_higher = left.0 > right.0;
        let (host, guest) = if left_is_higher {
            (left.1, right)
        } else {
            (right.1, left)
        };
        let (node, size) = self.read(host.1, retained)?;
        let retained = self.retain(retained, size)?;
        let DirectoryNode::Branch {
            height: actual,
            mut fences,
        } = node
        else {
            return Err(corrupt("directory height mismatch"));
        };
        check_branch(
            actual,
            &fences,
            Bounds {
                height: Some(height),
                lower: None,
                upper: Some(&host.0),
            },
        )?;
        if left_is_higher {
            let edge = fences.pop().expect("a branch has children");
            fences.extend(self.join((height - 1, edge), guest, retained)?.pages);
        } else {
            let edge = fences.remove(0);
            let joined = self.join(guest, (height - 1, edge), retained)?.pages;
            fences.splice(0..0, joined);
        }
        Ok(Forest {
            height,
            pages: emit_branches(self.store, height, &fences, self.budget, Some(host.1))?,
        })
    }
}

/// Each child of a branch with the edits that belong to it. Those after the
/// last fence belong to the last child.
fn split_edits<'a>(
    fences: &'a [Page],
    mut edits: &'a [FileEdit],
    at: usize,
) -> impl Iterator<Item = (&'a Page, &'a [FileEdit])> {
    fences.iter().enumerate().map(move |(i, page)| {
        let end = if i + 1 == fences.len() {
            edits.len()
        } else {
            edits.partition_point(|edit| edit.0[at].as_slice() <= page.0.as_slice())
        };
        let (own, rest) = edits.split_at(end);
        edits = rest;
        (page, own)
    })
}

fn check_leaf(entries: &[Entry], bounds: Bounds<'_>) -> Result<()> {
    if bounds.height.is_some_and(|height| height != 0) {
        return Err(corrupt("directory height mismatch"));
    }
    check_interval(entries, bounds.lower, bounds.upper)
}

fn check_branch(height: u64, fences: &[Page], bounds: Bounds<'_>) -> Result<()> {
    if bounds.height.is_some_and(|expected| expected != height) {
        return Err(corrupt("directory height mismatch"));
    }
    let (Some(first), Some(last)) = (fences.first(), fences.last()) else {
        return Err(corrupt("empty directory branch"));
    };
    if bounds.upper.is_some_and(|upper| last.0.as_slice() != upper)
        || bounds
            .lower
            .is_some_and(|lower| first.0.as_slice() <= lower)
    {
        return Err(corrupt("directory interval mismatch"));
    }
    Ok(())
}

// Incremental splits leave room on both sides. Greedily filling one page and
// emitting a single-row tail makes random subsequent inserts repeatedly rewrite
// full pages, even though every page individually respects the writer target.
fn balanced_pivot(weights: &[usize], minimum: usize) -> Result<usize> {
    if weights.len() < 2 * minimum {
        return Err(Error::Limit("directory branch cannot fit writer target"));
    }
    let total = weights.iter().try_fold(0usize, |sum, &weight| {
        sum.checked_add(weight)
            .ok_or(Error::Limit("directory split weights"))
    })?;
    let mut left = weights[..minimum].iter().sum::<usize>();
    let mut best = minimum;
    let mut distance = left.abs_diff(total - left);
    for pivot in minimum + 1..=weights.len() - minimum {
        left += weights[pivot - 1];
        let next = left.abs_diff(total - left);
        if next < distance {
            best = pivot;
            distance = next;
        }
    }
    Ok(best)
}

pub(super) fn emit_leaves<S: ObjectStore + ?Sized>(
    store: &mut S,
    entries: &[Entry],
    budget: &mut Budget,
    prior: Option<ObjectRef>,
    write_limit: usize,
) -> Result<Pages> {
    let mut result = Vec::new();
    let mut pending = Vec::new();
    pending.push(0..entries.len());
    while let Some(range) = pending.pop() {
        budget.time()?;
        let rows = &entries[range.clone()];
        let fits = {
            let (value, children) = encode_leaf(rows);
            rows.len() <= DIRECTORY_WRITE_ROWS
                && fits_leaf(&value, &children)
                && canonical_size(&value, &children) <= write_limit
        };
        if fits {
            result.push(store_leaf_after(store, rows, prior)?);
            continue;
        }
        if rows.len() < 2 {
            return Err(Error::Limit("directory entry too large for writer target"));
        }
        let weights: Vec<_> = rows
            .iter()
            .map(|entry| {
                let (value, children) = encode_leaf(std::slice::from_ref(entry));
                canonical_size(&value, &children)
            })
            .collect();
        let pivot = range.start + balanced_pivot(&weights, 1)?;
        pending.push(pivot..range.end);
        pending.push(range.start..pivot);
    }
    Ok(result)
}

pub(super) fn emit_branches<S: ObjectStore + ?Sized>(
    store: &mut S,
    height: u64,
    fences: &[(Vec<u8>, ObjectRef)],
    budget: &mut Budget,
    prior: Option<ObjectRef>,
) -> Result<Pages> {
    let mut result = Vec::new();
    let mut pending = Vec::new();
    pending.push(0..fences.len());
    let limit = budget.directory_write_limit.min(PAGE_LIMIT);
    while let Some(range) = pending.pop() {
        budget.time()?;
        let rows = &fences[range.clone()];
        let fits = {
            let (value, children) = encode_branch(height, rows);
            fits(&value, &children) && canonical_size(&value, &children) <= limit
        };
        if fits {
            result.push(store_branch_after(store, height, rows, prior)?);
            continue;
        }
        let weights: Vec<_> = rows
            .iter()
            .map(|row| {
                let (value, children) = encode_branch(height, std::slice::from_ref(row));
                canonical_size(&value, &children)
            })
            .collect();
        let pivot = range.start + balanced_pivot(&weights, 2)?;
        pending.push(pivot..range.end);
        pending.push(range.start..pivot);
    }
    Ok(result)
}
