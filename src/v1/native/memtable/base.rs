//! The published checkpoint below the tables, which reads and scans share.
use super::*;
use resources::Budget;
use resources::pages::{self, RowIndexes, SharedEntry};

/// One pinned checkpoint. Its references are valid for its own file only.
pub(super) struct Base {
    pub reader: NativeReader,
    snapshot: ObjectRef,
    directory: ObjectRef,
    // Row positions of directory pages, so that repeated lookups do not pass
    // over each row. Bounded, and dropped together with the pages they describe.
    rows: Mutex<RowIndexes>,
}
impl Base {
    pub fn new(reader: NativeReader, snapshot: ObjectRef, directory: ObjectRef) -> Arc<Self> {
        Arc::new(Self {
            reader,
            snapshot,
            directory,
            rows: Mutex::default(),
        })
    }
    pub fn is_empty(&self) -> bool {
        self.directory.hash == empty_directory_hash()
    }
    pub fn snapshot(&self) -> ObjectRef {
        self.snapshot
    }
    pub fn directory(&self) -> ObjectRef {
        self.directory
    }
    fn lookup(&self, key: &[u8], limits: &Limits) -> Result<Option<SharedEntry>> {
        if self.is_empty() {
            return Ok(None);
        }
        pages::lookup(
            &self.reader,
            self.directory,
            &file_name(key),
            &mut Budget::new(limits.clone()),
            Some(&self.rows),
        )
    }
    /// The length of the value of a key.
    pub fn length(&self, key: &[u8], limits: &Limits) -> Result<Option<u64>> {
        self.lookup(key, limits)?
            .map(|entry| file(&entry)?[0].uint())
            .transpose()
    }
    pub fn get(&self, key: &[u8], maximum: usize, limits: &Limits) -> Result<Option<Vec<u8>>> {
        self.lookup(key, limits)?
            .map(|entry| self.value(&entry, maximum, limits))
            .transpose()
    }
    pub fn value(&self, entry: &SharedEntry, maximum: usize, limits: &Limits) -> Result<Vec<u8>> {
        let [length, storage, data] = file(entry)?;
        let length = length.uint()?;
        if length > maximum as u64 || length > (limits.max_memory_bytes / 2) as u64 {
            return Err(Error::Limit("bounded file output memory"));
        }
        if storage.uint()? == 0 {
            return Ok(data.bytes()?.to_vec());
        }
        let archive = ArchiveReader::from_directory_ref(
            &self.reader,
            self.snapshot,
            self.directory,
            true,
            limits.clone(),
        );
        let mut budget = Budget::new(limits.clone());
        budget.entry(length)?;
        let mut output = Vec::with_capacity(length as usize);
        archive.read_entry(&entry.owned()?, 0, length, &mut output, &mut budget)?;
        Ok(output)
    }
}

fn file(entry: &SharedEntry) -> Result<[crate::v1::cbor_view::Item<'_>; 3]> {
    let [_, kind, _, file] = entry.fields()?;
    if kind.uint()? != 0 {
        return Err(corrupt("memtable expected file"));
    }
    file.fields()
}
