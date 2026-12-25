//! Read-only directory navigation retaining just the selected authenticated page.
use super::tree::{Entry, EntryData, FileData};
use super::*;
use crate::v1::cbor_view::{self, Item};
use std::{ops::Range, sync::Arc};
pub(crate) struct SharedEntry {
    pub object: Arc<CanonicalObject>,
    pub row: Range<usize>,
}
impl SharedEntry {
    pub fn fields(&self) -> Result<[Item<'_>; 4]> {
        cbor_view::admitted(&self.object.bytes[self.row.clone()])?.fields()
    }
    pub fn child(&self, item: Item<'_>) -> Result<ObjectRef> {
        self.object
            .children
            .get(usize::try_from(item.uint()?).map_err(|_| corrupt("child index"))?)
            .copied()
            .ok_or_else(|| corrupt("child index"))
    }
    pub fn owned(&self) -> Result<Entry> {
        EntryView {
            object: self.object.as_ref().into(),
            row: cbor_view::admitted(&self.object.bytes[self.row.clone()])?,
        }
        .owned()
    }
}

/// One already admitted directory row, borrowing its page only for a visit.
#[derive(Clone, Copy)]
pub(crate) struct EntryView<'a> {
    pub object: ObjectView<'a>,
    pub row: Item<'a>,
}
impl<'a> EntryView<'a> {
    pub fn fields(self) -> Result<[Item<'a>; 4]> {
        self.row.fields()
    }
    pub fn child(self, item: Item<'_>) -> Result<ObjectRef> {
        self.object
            .children
            .get(usize::try_from(item.uint()?).map_err(|_| corrupt("child index"))?)
            .copied()
            .ok_or_else(|| corrupt("child index"))
    }
    pub fn owned(self) -> Result<Entry> {
        let [n, k, m, v] = self.fields()?;
        let data = match k.uint()? {
            0 => {
                let [l, s, d] = v.fields()?;
                EntryData::File {
                    length: l.uint()?,
                    data: if s.uint()? == 0 {
                        FileData::Inline(d.bytes()?.to_vec())
                    } else {
                        FileData::Extents(self.child(d)?)
                    },
                }
            }
            1 => EntryData::Directory(self.child(v)?),
            2 => EntryData::Symlink(v.bytes()?.to_vec()),
            _ => return Err(corrupt("directory type")),
        };
        Ok(Entry {
            name: n.bytes()?.to_vec(),
            metadata: cbor::decode(m.encoded())?,
            data,
        })
    }
}
struct Bound {
    bytes: [u8; 4096],
    len: usize,
}
impl Bound {
    fn new() -> Self {
        Self {
            bytes: [0; 4096],
            len: 0,
        }
    }
    fn set(&mut self, key: &[u8]) -> Result<()> {
        if key.len() > self.bytes.len() {
            return Err(Error::Limit("directory key"));
        }
        self.bytes[..key.len()].copy_from_slice(key);
        self.len = key.len();
        Ok(())
    }
    fn get(&self) -> Option<&[u8]> {
        (self.len > 0).then_some(&self.bytes[..self.len])
    }
}
/// Row positions of directory pages, so that a later lookup in the same page
/// is a binary search instead of a pass over each row. A reader owns one.
/// The positions take at most [`ROW_INDEX_BYTES`]; a full index starts again.
#[derive(Default)]
pub(crate) struct RowIndexes {
    // The start of each row and the end of the last row. None for a page
    // whose keys are not in strictly increasing order: a lookup in it passes
    // over each row, as it does without an index.
    pages: std::collections::HashMap<ObjectRef, Option<Arc<Vec<u32>>>>,
    bytes: usize,
}
const ROW_INDEX_BYTES: usize = 1024 * 1024;
// A pass over fewer rows costs less than an index lookup.
const INDEXED_ROWS: usize = 16;

fn row_index(
    indexes: Option<&std::sync::Mutex<RowIndexes>>,
    page: ObjectRef,
    object: &CanonicalObject,
    rows: cbor_view::Items<'_>,
    fields: usize,
) -> Result<Option<Arc<Vec<u32>>>> {
    let Some(indexes) = indexes else {
        return Ok(None);
    };
    if rows.len() < INDEXED_ROWS {
        return Ok(None);
    }
    if let Some(known) = indexes.lock().unwrap().pages.get(&page) {
        return Ok(known.clone());
    }
    let base = object.bytes.as_ptr() as usize;
    let mut offsets = Vec::with_capacity(rows.len().min(object.bytes.len()) + 1);
    let mut previous: Option<&[u8]> = None;
    let mut sorted = true;
    let mut end = 0;
    for row in rows {
        let row = row?;
        let key = row.first_field(fields)?.bytes()?;
        sorted &= previous.is_none_or(|previous| previous < key);
        previous = Some(key);
        let start = row.encoded().as_ptr() as usize - base;
        offsets.push(start as u32);
        end = start + row.encoded().len();
    }
    offsets.push(end as u32);
    let built = sorted.then(|| Arc::new(offsets));
    let size = built.as_ref().map_or(0, |offsets| offsets.len() * 4) + 64;
    let mut indexes = indexes.lock().unwrap();
    if indexes.bytes + size > ROW_INDEX_BYTES {
        indexes.pages.clear();
        indexes.bytes = 0;
    }
    indexes.bytes += size;
    indexes.pages.insert(page, built.clone());
    Ok(built)
}
fn indexed_row<'a>(object: &'a CanonicalObject, offsets: &[u32], row: usize) -> Result<Item<'a>> {
    cbor_view::admitted(
        object
            .bytes
            .get(offsets[row] as usize..offsets[row + 1] as usize)
            .ok_or_else(|| corrupt("directory row index"))?,
    )
}
// The first row whose key is not less than `name`, in a page with keys in
// strictly increasing order.
fn indexed_position(
    object: &CanonicalObject,
    offsets: &[u32],
    fields: usize,
    name: &[u8],
) -> Result<usize> {
    let (mut low, mut high) = (0, offsets.len() - 1);
    while low < high {
        let middle = low + (high - low) / 2;
        if indexed_row(object, offsets, middle)?
            .first_field(fields)?
            .bytes()?
            < name
        {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    Ok(low)
}

pub(crate) fn lookup<S: ObjectStore + ?Sized>(
    store: &S,
    mut root: ObjectRef,
    name: &[u8],
    budget: &mut Budget,
    indexes: Option<&std::sync::Mutex<RowIndexes>>,
) -> Result<Option<SharedEntry>> {
    let mut expected_height = None;
    let mut lower = Bound::new();
    let mut upper = Bound::new();
    loop {
        budget.edge()?;
        let object = budget.get(store, root)?;
        if object.version != 1 {
            return Err(Error::Unsupported("directory schema".into()));
        }
        let body = cbor_view::admitted(&object.bytes)?;
        match object.kind {
            3 => {
                if expected_height.is_some_and(|h| h != 0) {
                    return Err(corrupt("directory height mismatch"));
                }
                let mut first = None;
                let mut last = None;
                let mut selected = None;
                if let Some(offsets) = row_index(indexes, root, &object, body.array()?, 4)? {
                    let rows = offsets.len() - 1;
                    let key = |row| indexed_row(&object, &offsets, row)?.first_field(4)?.bytes();
                    first = Some(key(0)?);
                    last = Some(key(rows - 1)?);
                    let position = indexed_position(&object, &offsets, 4, name)?;
                    if position < rows && key(position)? == name {
                        selected = Some(offsets[position] as usize..offsets[position + 1] as usize);
                    }
                } else {
                    for row in body.array()? {
                        let row = row?;
                        let key = row.first_field(4)?.bytes()?;
                        first = first.or(Some(key));
                        last = Some(key);
                        if key == name {
                            let start =
                                row.encoded().as_ptr() as usize - object.bytes.as_ptr() as usize;
                            selected = Some(start..start + row.encoded().len());
                        }
                    }
                }
                if lower.get().is_some() || upper.get().is_some() {
                    let first = first.ok_or_else(|| corrupt("empty branch child"))?;
                    let last = last.unwrap();
                    if lower.get().is_some_and(|l| first <= l)
                        || upper.get().is_some_and(|u| last != u)
                    {
                        return Err(corrupt("directory leaf interval mismatch"));
                    }
                }
                return Ok(selected.map(|row| SharedEntry { object, row }));
            }
            4 => {
                let [h, rows] = body.fields()?;
                let h = h.uint()?;
                if expected_height.is_some_and(|e| e != h) {
                    return Err(corrupt("directory height mismatch"));
                }
                let mut first = None;
                let mut last = None;
                let mut selected = None;
                if let Some(offsets) = row_index(indexes, root, &object, rows.array()?, 2)? {
                    let count = offsets.len() - 1;
                    let key = |row| indexed_row(&object, &offsets, row)?.first_field(2)?.bytes();
                    first = Some(key(0)?);
                    last = Some(key(count - 1)?);
                    let position = indexed_position(&object, &offsets, 2, name)?;
                    if position < count {
                        let [k, r] = indexed_row(&object, &offsets, position)?.fields()?;
                        let prior = match position {
                            0 => None,
                            position => Some(key(position - 1)?),
                        };
                        selected = Some((prior, k.bytes()?, r.uint()?));
                    }
                } else {
                    let mut prior = None;
                    for row in rows.array()? {
                        let [k, r] = row?.fields()?;
                        let key = k.bytes()?;
                        first = first.or(Some(key));
                        last = Some(key);
                        if selected.is_none() && key >= name {
                            selected = Some((prior, key, r.uint()?));
                        }
                        prior = Some(key);
                    }
                }
                let first = first.ok_or_else(|| corrupt("empty directory branch"))?;
                if upper.get().is_some_and(|u| Some(u) != last)
                    || lower.get().is_some_and(|l| first <= l)
                {
                    return Err(corrupt("directory interval mismatch"));
                }
                let Some((prior, key, index)) = selected else {
                    return Ok(None);
                };
                let next = *object
                    .children
                    .get(index as usize)
                    .ok_or_else(|| corrupt("child index"))?;
                budget.check_reference(root, next)?;
                if let Some(prior) = prior {
                    lower.set(prior)?;
                }
                upper.set(key)?;
                root = next;
                expected_height = Some(h - 1);
            }
            _ => return Err(corrupt("expected directory node")),
        }
    }
}

/// Follow the union of sorted lookup routes. Shared prefixes and leaf
/// validation are paid once, even on a reader with no cached pages.
pub(crate) fn visit_names<S: ObjectStore + ?Sized>(
    store: &S,
    root: ObjectRef,
    names: &[&[u8]],
    budget: &mut Budget,
    visit: &mut impl FnMut(&[u8], Option<SharedEntry>) -> Result<()>,
) -> Result<()> {
    NameVisit {
        store,
        budget,
        visit,
        matches: Vec::new(),
    }
    .page(root, names, Interval::default(), 0)
}

#[derive(Default)]
struct Interval<'a> {
    lower: Option<&'a [u8]>,
    upper: Option<&'a [u8]>,
    height: Option<u64>,
}

impl Interval<'_> {
    fn check(&self, height: u64, first: Option<&[u8]>, last: Option<&[u8]>) -> Result<()> {
        if self.height.is_some_and(|expected| expected != height) {
            return Err(corrupt("directory height mismatch"));
        }
        if self
            .lower
            .is_some_and(|lower| first.is_none_or(|key| key <= lower))
            || self.upper.is_some_and(|upper| last != Some(upper))
        {
            return Err(corrupt("directory interval mismatch"));
        }
        Ok(())
    }
}

struct NameVisit<'a, S: ?Sized, F> {
    store: &'a S,
    budget: &'a mut Budget,
    visit: &'a mut F,
    // Only matched rows need offsets. In particular, there is no per-page
    // allocation proportional to its entries or lifetime past this visit.
    matches: Vec<(usize, Range<usize>)>,
}

impl<S, F> NameVisit<'_, S, F>
where
    S: ObjectStore + ?Sized,
    F: FnMut(&[u8], Option<SharedEntry>) -> Result<()>,
{
    fn page(
        &mut self,
        root: ObjectRef,
        names: &[&[u8]],
        interval: Interval<'_>,
        ancestors: usize,
    ) -> Result<()> {
        if names.is_empty() {
            return Ok(());
        }
        self.budget.edge()?;
        let object = self.budget.get(self.store, root)?;
        let bytes = ObjectView::from(object.as_ref()).canonical_len();
        self.budget.memory(
            ancestors
                .saturating_add(bytes.saturating_mul(3))
                .saturating_add(
                    self.matches
                        .capacity()
                        .saturating_mul(size_of::<(usize, Range<usize>)>()),
                ),
        )?;
        if object.version != 1 {
            return Err(Error::Unsupported("directory schema".into()));
        }
        let body = cbor_view::admitted(&object.bytes)?;
        match object.kind {
            3 => self.leaf(&object, body, names, interval, ancestors),
            4 => {
                let [height, rows] = body.fields()?;
                let height = height.uint()?;
                let child_height = height
                    .checked_sub(1)
                    .filter(|height| *height < 16)
                    .ok_or_else(|| corrupt("directory branch height"))?;
                let mut keys = rows.array()?;
                let first = keys
                    .next()
                    .ok_or_else(|| corrupt("empty directory branch"))??
                    .first_field(2)?
                    .bytes()?;
                let last = keys
                    .last()
                    .ok_or_else(|| corrupt("directory branch with one child"))??
                    .first_field(2)?
                    .bytes()?;
                interval.check(height, Some(first), Some(last))?;

                let mut remaining = names;
                let mut lower = interval.lower;
                for row in rows.array()? {
                    let [upper, child] = row?.fields()?;
                    let upper = upper.bytes()?;
                    let split = remaining.partition_point(|&name| name <= upper);
                    if split != 0 {
                        let next = *object
                            .children
                            .get(
                                usize::try_from(child.uint()?)
                                    .map_err(|_| corrupt("child index"))?,
                            )
                            .ok_or_else(|| corrupt("child index"))?;
                        self.budget.check_reference(root, next)?;
                        self.page(
                            next,
                            &remaining[..split],
                            Interval {
                                lower,
                                upper: Some(upper),
                                height: Some(child_height),
                            },
                            ancestors.saturating_add(bytes),
                        )?;
                        remaining = &remaining[split..];
                        if remaining.is_empty() {
                            break;
                        }
                    }
                    lower = Some(upper);
                }
                for &missing in remaining {
                    self.budget.time()?;
                    (self.visit)(missing, None)?;
                }
                Ok(())
            }
            _ => Err(corrupt("expected directory node")),
        }
    }

    fn leaf(
        &mut self,
        object: &Arc<CanonicalObject>,
        body: Item<'_>,
        names: &[&[u8]],
        interval: Interval<'_>,
        ancestors: usize,
    ) -> Result<()> {
        let mut pending = 0;
        let mut first = None;
        let mut last = None;
        self.matches.clear();
        for row in body.array()? {
            let row = row?;
            let key = row.first_field(4)?.bytes()?;
            first = first.or(Some(key));
            last = Some(key);
            while pending < names.len() && names[pending] <= key {
                if names[pending] == key {
                    if self.matches.len() == self.matches.capacity() {
                        let capacity = self.matches.capacity().max(4).saturating_mul(2);
                        self.budget.memory(
                            ancestors
                                .saturating_add(ObjectView::from(object.as_ref()).canonical_len())
                                .saturating_add(capacity.saturating_mul(size_of::<(
                                    usize,
                                    Range<usize>,
                                )>(
                                ))),
                        )?;
                        self.matches.reserve_exact(capacity - self.matches.len());
                    }
                    let start = row.encoded().as_ptr() as usize - object.bytes.as_ptr() as usize;
                    self.matches
                        .push((pending, start..start + row.encoded().len()));
                }
                pending += 1;
            }
        }
        interval.check(0, first, last)?;
        let mut found = self.matches.iter().peekable();
        for (position, &name) in names.iter().enumerate() {
            self.budget.time()?;
            let entry = found
                .next_if(|(matched, _)| *matched == position)
                .map(|(_, row)| SharedEntry {
                    object: Arc::clone(object),
                    row: row.clone(),
                });
            (self.visit)(name, entry)?;
        }
        Ok(())
    }
}

/// The entries of one directory in name order, from any name on. It retains one
/// authenticated page for each level of the tree, and reads the next one only
/// when it gets there.
#[cfg(feature = "native")]
pub(crate) struct Cursor {
    from: Vec<u8>,
    levels: Vec<Level>,
}
#[cfg(feature = "native")]
struct Level {
    page: ObjectRef,
    object: Arc<CanonicalObject>,
    height: u64,
    /// The start of each row and the end of the last one.
    rows: Vec<u32>,
    next: usize,
    /// All names in the page are greater.
    lower: Option<Vec<u8>>,
}
#[cfg(feature = "native")]
impl Cursor {
    pub fn new<S: ObjectStore + ?Sized>(
        store: &S,
        root: ObjectRef,
        from: Vec<u8>,
        budget: &mut Budget,
    ) -> Result<Self> {
        let mut cursor = Self {
            from,
            levels: Vec::new(),
        };
        cursor.open(store, root, None, None, None, budget)?;
        Ok(cursor)
    }

    fn open<S: ObjectStore + ?Sized>(
        &mut self,
        store: &S,
        page: ObjectRef,
        expected: Option<u64>,
        lower: Option<Vec<u8>>,
        upper: Option<&[u8]>,
        budget: &mut Budget,
    ) -> Result<()> {
        budget.edge()?;
        let object = budget.get(store, page)?;
        if object.version != 1 {
            return Err(Error::Unsupported("directory schema".into()));
        }
        let body = cbor_view::admitted(&object.bytes)?;
        let (height, items, fields) = match object.kind {
            3 => (0, body.array()?, 4),
            4 => {
                let [height, rows] = body.fields()?;
                let height = height.uint()?;
                if !(1..=16).contains(&height) {
                    return Err(corrupt("directory branch height"));
                }
                (height, rows.array()?, 2)
            }
            _ => return Err(corrupt("expected directory node")),
        };
        if expected.is_some_and(|expected| expected != height) {
            return Err(corrupt("directory height mismatch"));
        }
        let base = object.bytes.as_ptr() as usize;
        let mut rows = Vec::with_capacity(items.len() + 1);
        let mut previous = lower.as_deref();
        let mut next = 0;
        let mut end = 0;
        for row in items {
            let row = row?;
            let key = row.first_field(fields)?.bytes()?;
            if previous.is_some_and(|previous| previous >= key) {
                return Err(corrupt("directory interval mismatch"));
            }
            previous = Some(key);
            next += usize::from(key < self.from.as_slice());
            let start = row.encoded().as_ptr() as usize - base;
            rows.push(start as u32);
            end = start + row.encoded().len();
        }
        if rows.is_empty() && (height > 0 || upper.is_some())
            || upper.is_some_and(|upper| previous != Some(upper))
        {
            return Err(corrupt("directory interval mismatch"));
        }
        rows.push(end as u32);
        self.levels.push(Level {
            page,
            object,
            height,
            rows,
            next,
            lower,
        });
        Ok(())
    }

    pub fn next<S: ObjectStore + ?Sized>(
        &mut self,
        store: &S,
        budget: &mut Budget,
    ) -> Result<Option<SharedEntry>> {
        loop {
            let Some(level) = self.levels.last_mut() else {
                return Ok(None);
            };
            let row = level.next;
            if row + 1 >= level.rows.len() {
                self.levels.pop();
                continue;
            }
            level.next += 1;
            if level.height == 0 {
                return Ok(Some(SharedEntry {
                    object: level.object.clone(),
                    row: level.rows[row] as usize..level.rows[row + 1] as usize,
                }));
            }
            let [upper, child] = indexed_row(&level.object, &level.rows, row)?.fields()?;
            let upper = upper.bytes()?.to_vec();
            let child = *level
                .object
                .children
                .get(usize::try_from(child.uint()?).map_err(|_| corrupt("child index"))?)
                .ok_or_else(|| corrupt("child index"))?;
            budget.check_reference(level.page, child)?;
            let lower = match row {
                0 => level.lower.clone(),
                row => Some(
                    indexed_row(&level.object, &level.rows, row - 1)?
                        .first_field(2)?
                        .bytes()?
                        .to_vec(),
                ),
            };
            let height = level.height - 1;
            self.open(store, child, Some(height), lower, Some(&upper), budget)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::MemoryStore;
    use crate::v1::resources::ArchiveBuilder;

    #[test]
    fn sorted_directory_visit_matches_points_and_admits_only_selected_pages() {
        use std::cell::Cell;

        let mut store = MemoryStore::sealed();
        let snapshot = {
            let mut builder = ArchiveBuilder::new(&mut store);
            builder.set_page_limit(4096).unwrap();
            for ordinal in (0..6400u32).step_by(2) {
                builder
                    .add_file(
                        &[b"records".to_vec(), format!("key{ordinal:05}").into_bytes()],
                        &ordinal.to_le_bytes(),
                    )
                    .unwrap();
            }
            builder.finish().unwrap()
        };
        store.publish(snapshot).unwrap();
        let snapshot = store.reader().unwrap().snapshot().unwrap();

        struct CountReads<'a>(&'a MemoryStore, Cell<usize>);
        impl ObjectStore for CountReads<'_> {
            fn get(&self, reference: ObjectRef) -> Result<CanonicalObject> {
                self.1.set(self.1.get() + 1);
                self.0.get(reference)
            }

            fn put(&mut self, _: u16, _: u16, _: &[u8], _: &[ObjectRef]) -> Result<ObjectRef> {
                unreachable!("read counter is read only")
            }
        }
        let counted = CountReads(&store, Cell::new(0));
        let reader = ArchiveReader::open(&counted, snapshot, Limits::default()).unwrap();
        let path = vec![b"records".to_vec()];
        let names: &[&[u8]] = &[
            b"a",
            b"key00000",
            b"key00002",
            b"key00002",
            b"key00003",
            b"key00004",
            b"key00812",
            b"key05462",
            b"key06398",
            b"z",
        ];
        counted.1.set(0);
        let expected = names
            .iter()
            .map(|name| {
                let mut path = path.clone();
                path.push(name.to_vec());
                reader.lookup_shared(&path).unwrap().map(|file| {
                    let Some(FileContents::Inline(value)) = file.file_contents().unwrap() else {
                        panic!("expected inline record")
                    };
                    value.to_vec()
                })
            })
            .collect::<Vec<_>>();
        let point_reads = counted.1.replace(0);
        let mut actual = Vec::new();
        reader
            .visit_directory_names(&path, names, |name, file| {
                assert_eq!(name, names[actual.len()]);
                actual.push(file.map(|file| {
                    let Some(FileContents::Inline(value)) = file.file_contents().unwrap() else {
                        panic!("expected inline record")
                    };
                    value.to_vec()
                }));
                Ok(())
            })
            .unwrap();
        assert_eq!(actual, expected);
        assert!(counted.1.get() < point_reads);
        assert!(
            reader
                .visit_directory_names(&path, &[b"z", b"a"], |_, _| {
                    panic!("unsorted input must fail before callbacks")
                })
                .is_err()
        );

        let limited = ArchiveReader::open(
            &store,
            snapshot,
            Limits {
                max_entries: 2,
                ..Limits::default()
            },
        )
        .unwrap();
        assert!(matches!(
            limited.visit_directory_names(&path, names, |_, _| Ok(())),
            Err(Error::Limit("directory batch names"))
        ));
    }

    #[test]
    fn indexed_lookup_agrees_with_a_pass_over_each_row() {
        let mut store = MemoryStore::sealed();
        let root = {
            let mut builder = ArchiveBuilder::new(&mut store);
            // Small pages give the directory several branch levels.
            builder.set_page_limit(4096).unwrap();
            for ordinal in (0..3000u32).step_by(2) {
                builder
                    .add_file(&[format!("f{ordinal:05}").into_bytes()], b"x")
                    .unwrap();
            }
            builder.finish_directory().unwrap()
        };
        let indexes = std::sync::Mutex::new(RowIndexes::default());
        let mut names: Vec<Vec<u8>> = (0..3001u32)
            .map(|ordinal| format!("f{ordinal:05}").into_bytes())
            .collect();
        names.extend([
            b"a".to_vec(),
            b"f".to_vec(),
            b"f00000\0".to_vec(),
            b"z".to_vec(),
        ]);
        // The second pass finds each page in the index.
        for _ in 0..2 {
            for name in &names {
                let mut budget = Budget::new(Limits::default());
                let expected = lookup(&store, root, name, &mut budget, None).unwrap();
                let mut budget = Budget::new(Limits::default());
                let actual = lookup(&store, root, name, &mut budget, Some(&indexes)).unwrap();
                assert_eq!(expected.is_some(), actual.is_some(), "{name:?}");
                if let (Some(expected), Some(actual)) = (expected, actual) {
                    assert_eq!(expected.row, actual.row);
                    assert_eq!(expected.object.bytes, actual.object.bytes);
                }
            }
        }
        let indexes = indexes.lock().unwrap();
        assert!(indexes.pages.len() > 2);
        assert!(indexes.pages.values().all(Option::is_some));
        assert!(indexes.bytes <= ROW_INDEX_BYTES);
    }
}
