//! Consistent views of a store, and scans over them.
use super::base::Base;
use super::*;
use resources::Budget;
use resources::pages::{Cursor, SharedEntry};
use std::collections::btree_map;
use std::iter::{FusedIterator, Peekable};
use std::ops::{Bound, RangeBounds};

/// The content of a [`MemtableStore`] at one moment: every change up to
/// [`sequence`](Self::sequence) and none after it.
///
/// Later writes, checkpoints and compactions do not change a snapshot, and it
/// does not hold them up. Until it is dropped it keeps the file that it reads,
/// and in memory the changes that no checkpoint had at that moment. These are
/// not a part of the memory limit of the store. A snapshot can outlive its store.
///
/// ```
/// use sac::{MemtableOptions, MemtableStore};
///
/// # fn main() -> sac::Result<()> {
/// # let directory = tempfile::tempdir()?;
/// # let path = directory.path().join("users.sac");
/// let store = MemtableStore::create(path, [1; 16], MemtableOptions::default())?;
/// store.put(b"user/1", b"Ada")?;
/// store.put(b"user/2", b"Grace")?;
/// store.put(b"zone/1", b"UTC")?;
///
/// let snapshot = store.snapshot()?;
/// store.delete(b"user/1")?;
///
/// let users = snapshot.prefix(b"user/").collect::<sac::Result<Vec<_>>>()?;
/// assert_eq!(users.len(), 2);
/// assert_eq!(users[0], (b"user/1".to_vec(), b"Ada".to_vec()));
/// # Ok(())
/// # }
/// ```
pub struct MemtableSnapshot {
    pub(super) base: Arc<Base>,
    pub(super) changes: Table,
    pub(super) entries: u64,
    pub(super) logical_bytes: u64,
    pub(super) sequence: u64,
    pub(super) maximum: usize,
    pub(super) limits: Limits,
}
impl MemtableSnapshot {
    /// Number of the latest change in this snapshot.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    /// Keys that have a value.
    pub fn len(&self) -> u64 {
        self.entries
    }
    /// Whether no key has a value.
    pub fn is_empty(&self) -> bool {
        self.entries == 0
    }
    /// Bytes of all values.
    pub fn logical_bytes(&self) -> u64 {
        self.logical_bytes
    }
    /// The value of a key.
    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        check_key(key)?;
        match self.changes.get(key) {
            Some(value) => Ok(value.as_deref().map(<[u8]>::to_vec)),
            None => self.base.get(key, self.maximum, &self.limits),
        }
    }
    /// All keys and values in ascending order of their keys.
    pub fn iter(&self) -> MemtableRange<'_> {
        self.between(Bound::Unbounded, Bound::Unbounded)
    }
    /// The keys and values in a range of keys, in ascending order. Only the
    /// pages that hold the range are read, each when the iterator reaches it.
    pub fn range<K: AsRef<[u8]>, R: RangeBounds<K>>(&self, range: R) -> MemtableRange<'_> {
        self.between(
            range.start_bound().map(AsRef::as_ref),
            range.end_bound().map(AsRef::as_ref),
        )
    }
    /// The keys and values whose keys start with `prefix`, in ascending order.
    pub fn prefix(&self, prefix: &[u8]) -> MemtableRange<'_> {
        // The first key after all of them. There is none after 0xff bytes only.
        let end = prefix.iter().rposition(|byte| *byte != 0xff).map(|last| {
            let mut end = prefix[..=last].to_vec();
            end[last] += 1;
            end
        });
        self.between(
            Bound::Included(prefix),
            end.as_deref().map_or(Bound::Unbounded, Bound::Excluded),
        )
    }
    fn between(&self, start: Bound<&[u8]>, end: Bound<&[u8]>) -> MemtableRange<'_> {
        let nothing = match (start, end) {
            (Bound::Included(start), Bound::Included(end)) => start > end,
            (
                Bound::Included(start) | Bound::Excluded(start),
                Bound::Included(end) | Bound::Excluded(end),
            ) => start >= end,
            _ => false,
        };
        // The range of an ordered map must not be reversed.
        let changes = if nothing {
            self.changes
                .range::<[u8], _>((Bound::Included(&[][..]), Bound::Excluded(&[][..])))
        } else {
            self.changes.range::<[u8], _>((start, end))
        };
        MemtableRange {
            snapshot: self,
            changes: changes.peekable(),
            stored: if nothing || self.base.is_empty() {
                Stored::Finished
            } else {
                Stored::At(match start {
                    Bound::Included(key) => file_name(key),
                    // The least key after this one.
                    Bound::Excluded(key) => file_name(&[key, &[0]].concat()),
                    Bound::Unbounded => file_name(&[]),
                })
            },
            next: None,
            end: end.map(<[u8]>::to_vec),
        }
    }
    /// Check every stored byte of the checkpoint below this snapshot, the shape
    /// of its directory and its recorded totals. Reads check what they use, so
    /// this only finds damage earlier.
    pub fn verify(&self) -> Result<()> {
        let snapshot = self.base.snapshot();
        ArchiveReader::open(&self.base.reader, snapshot, self.limits.clone())?.verify()?;
        let profiles = crate::v1::profiles::SnapshotProfiles::discover(
            &self.base.reader,
            snapshot,
            &self.limits,
        )?;
        let root = profiles
            .open_root(&self.base.reader, PROFILE, 1, &self.limits, |_| false)?
            .ok_or_else(|| corrupt("memtable profile"))?;
        validate_memtable_profile(&self.base.reader, &profiles, &root, &self.limits)
    }
}
impl<'a> IntoIterator for &'a MemtableSnapshot {
    type Item = Result<(Vec<u8>, Vec<u8>)>;
    type IntoIter = MemtableRange<'a>;
    fn into_iter(self) -> MemtableRange<'a> {
        self.iter()
    }
}

type Changes<'a> = btree_map::Range<'a, Arc<[u8]>, Option<Arc<[u8]>>>;
enum Stored {
    /// Not opened yet: the first file name that the range can include.
    At(Vec<u8>),
    Open(Cursor),
    Finished,
}
/// Keys and values of a [`MemtableSnapshot`] in ascending order. It ends after
/// the first error.
pub struct MemtableRange<'a> {
    snapshot: &'a MemtableSnapshot,
    changes: Peekable<Changes<'a>>,
    stored: Stored,
    /// The next entry of the file, which a change can replace.
    next: Option<(Vec<u8>, SharedEntry)>,
    end: Bound<Vec<u8>>,
}
impl MemtableRange<'_> {
    fn advance(&mut self) -> Result<()> {
        // The limits are for one step. The caller can take any time between two.
        let mut budget = Budget::new(self.snapshot.limits.clone());
        let base = &self.snapshot.base;
        if let Stored::At(from) = &mut self.stored {
            let from = std::mem::take(from);
            self.stored = Stored::Open(Cursor::new(
                &base.reader,
                base.directory(),
                from,
                &mut budget,
            )?);
        }
        let Stored::Open(cursor) = &mut self.stored else {
            return Ok(());
        };
        let entry = cursor.next(&base.reader, &mut budget)?;
        self.next = entry
            .map(|entry| Ok::<_, Error>((file_key(entry.fields()?[0].bytes()?)?, entry)))
            .transpose()?
            .filter(|(key, _)| match &self.end {
                Bound::Included(end) => key <= end,
                Bound::Excluded(end) => key < end,
                Bound::Unbounded => true,
            });
        if self.next.is_none() {
            self.stored = Stored::Finished;
        }
        Ok(())
    }
    fn step(&mut self) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        loop {
            if self.next.is_none() {
                self.advance()?;
            }
            let changed = match (self.changes.peek(), &self.next) {
                (None, None) => return Ok(None),
                (None, Some(_)) => false,
                (Some(_), None) => true,
                (Some((change, _)), Some((stored, _))) => {
                    let order = change[..].cmp(stored);
                    if order.is_eq() {
                        self.next = None;
                    }
                    order.is_le()
                }
            };
            if changed {
                if let Some((key, Some(value))) = self.changes.next() {
                    return Ok(Some((key.to_vec(), value.to_vec())));
                }
            } else if let Some((key, entry)) = self.next.take() {
                let MemtableSnapshot {
                    base,
                    maximum,
                    limits,
                    ..
                } = self.snapshot;
                return Ok(Some((key, base.value(&entry, *maximum, limits)?)));
            }
        }
    }
}
impl Iterator for MemtableRange<'_> {
    type Item = Result<(Vec<u8>, Vec<u8>)>;
    fn next(&mut self) -> Option<Self::Item> {
        let step = self.step();
        if step.is_err() {
            self.stored = Stored::Finished;
            self.next = None;
            self.changes = Changes::default().peekable();
        }
        step.transpose()
    }
}
impl FusedIterator for MemtableRange<'_> {}
