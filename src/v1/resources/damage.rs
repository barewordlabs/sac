//! Find what is damaged in an archive, and pass over it.
//!
//! Every directory page and every part of a file is checked on its own. What a
//! damaged one held is lost, and all others are as good as before.
use super::pages::EntryView;
use super::read::{ArchiveReader, BorrowedPath};
use super::*;
use crate::v1::cbor_view;
use std::collections::HashSet;

/// What is damaged at the path of a [`DamagedEntry`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DamageScope {
    /// The content of this file.
    File,
    /// A part of the list of names in this directory. The entries in that part
    /// are not known. An empty path is the root.
    Directory,
}
/// Something that a damaged archive has lost.
#[derive(Clone, Debug)]
pub struct DamagedEntry {
    /// Path in the archive.
    pub path: ResourcePath,
    /// What is damaged there.
    pub scope: DamageScope,
    /// What reading it reported.
    pub reason: String,
}
/// What an archive still holds and what it has lost.
#[derive(Clone, Debug, Default)]
pub struct DamageSurvey {
    /// Entries of all kinds that are intact.
    pub entries: u64,
    /// Regular files among them.
    pub files: u64,
    /// Sum of the lengths of these files.
    pub logical_bytes: u64,
    /// What is damaged, in the order of an archive listing.
    pub damaged: Vec<DamagedEntry>,
}
impl DamageSurvey {
    /// Whether nothing is damaged.
    pub fn is_intact(&self) -> bool {
        self.damaged.is_empty()
    }
}

/// Only a reader that got wrong or no data met damage. Limits, and features that
/// this build does not have, say nothing about the archive.
fn is_damage(error: &Error) -> bool {
    matches!(error, Error::Corrupt(_) | Error::Missing | Error::Io(_))
}

/// The bounds that the parent of a page declares.
#[derive(Clone, Copy, Default)]
struct Bounds<'a> {
    height: Option<u64>,
    lower: Option<&'a [u8]>,
    upper: Option<&'a [u8]>,
}

/// A walk that goes on after a page that it cannot read.
struct Walk<'w, 'a, S: ObjectStore + ?Sized, V, D> {
    reader: &'w ArchiveReader<'a, S>,
    budget: &'w mut Budget,
    reserve: bool,
    path: BorrowedPath,
    visitor: &'w mut V,
    damaged: &'w mut D,
}
struct DamageFrame {
    page: std::sync::Arc<CanonicalObject>,
    offset: usize,
    remaining: usize,
    kind: DamageFrameKind,
}

enum DamageFrameKind {
    Leaf {
        pop_path_on_resume: bool,
    },
    Branch {
        root: ObjectRef,
        depth: usize,
        height: u64,
        lower: Option<Vec<u8>>,
    },
}

impl<S, V, D> Walk<'_, '_, S, V, D>
where
    S: ObjectStore + ?Sized,
    V: FnMut(&BorrowedPath, EntryView<'_>, &mut Budget) -> Result<()>,
    D: FnMut(&BorrowedPath, Error) -> Result<()>,
{
    fn open_page(
        &mut self,
        root: ObjectRef,
        bounds: Bounds<'_>,
        depth: usize,
    ) -> Result<Option<DamageFrame>> {
        self.budget.depth(depth)?;
        self.budget.edge()?;
        let page = match self
            .budget
            .get(self.reader.store(), root)
            .and_then(|page| check_page(&page, bounds).map(|()| page))
        {
            Ok(page) => page,
            Err(error) if is_damage(&error) => {
                (self.damaged)(&self.path, error)?;
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let body = cbor_view::admitted(&page.bytes)?;
        let (offset, remaining, kind) = if page.kind == 3 {
            let rows = body.array()?;
            let offset = page.bytes.len() - rows.remaining_bytes().len();
            let remaining = rows.len();
            (
                offset,
                remaining,
                DamageFrameKind::Leaf {
                    pop_path_on_resume: false,
                },
            )
        } else {
            let [height, rows] = body.fields()?;
            let height = height.uint()?;
            let rows = rows.array()?;
            let offset = page.bytes.len() - rows.remaining_bytes().len();
            let remaining = rows.len();
            (
                offset,
                remaining,
                DamageFrameKind::Branch {
                    root,
                    depth,
                    height,
                    lower: bounds.lower.map(<[u8]>::to_vec),
                },
            )
        };
        Ok(Some(DamageFrame {
            page,
            offset,
            remaining,
            kind,
        }))
    }

    fn page(&mut self, root: ObjectRef, bounds: Bounds<'_>, depth: usize) -> Result<()> {
        let Some(initial) = self.open_page(root, bounds, depth)? else {
            return Ok(());
        };
        let mut stack = vec![initial];
        while let Some(frame) = stack.last_mut() {
            match &mut frame.kind {
                DamageFrameKind::Leaf { pop_path_on_resume } => {
                    if *pop_path_on_resume {
                        self.path.pop();
                        *pop_path_on_resume = false;
                    }
                    if frame.remaining == 0 {
                        stack.pop();
                        continue;
                    }
                    let mut iter = cbor_view::Items::from_raw(
                        &frame.page.bytes[frame.offset..],
                        frame.remaining,
                    );
                    let row = iter.next().expect("remaining > 0")?;
                    frame.offset = frame.page.bytes.len() - iter.remaining_bytes().len();
                    frame.remaining = iter.len();
                    let entry = EntryView {
                        object: frame.page.as_ref().into(),
                        row,
                    };
                    let [name, kind, _, value] = entry.fields()?;
                    let (logical, child) = match kind.uint()? {
                        0 => (value.fields::<3>()?[0].uint()?, None),
                        1 => (0, Some(entry.child(value)?)),
                        2 => (0, None),
                        _ => return Err(corrupt("directory type")),
                    };
                    self.path.push(name.bytes()?);
                    if self.reserve {
                        self.budget.entry(logical)?;
                    }
                    (self.visitor)(&self.path, entry, self.budget)?;
                    if let Some(child) = child {
                        self.budget.depth(self.path.len())?;
                        self.budget
                            .memory((self.path.len() + 1).saturating_mul(DIRECTORY_LEAF_LIMIT))?;
                        if let Some(child_frame) = self.open_page(child, Bounds::default(), 0)? {
                            *pop_path_on_resume = true;
                            stack.push(child_frame);
                        } else {
                            self.path.pop();
                        }
                    } else {
                        self.path.pop();
                    }
                }
                DamageFrameKind::Branch {
                    root,
                    depth,
                    height,
                    lower,
                } => {
                    if frame.remaining == 0 {
                        stack.pop();
                        continue;
                    }
                    let mut iter = cbor_view::Items::from_raw(
                        &frame.page.bytes[frame.offset..],
                        frame.remaining,
                    );
                    let row = iter.next().expect("remaining > 0")?;
                    frame.offset = frame.page.bytes.len() - iter.remaining_bytes().len();
                    frame.remaining = iter.len();
                    let [upper, child] = row.fields()?;
                    let upper = upper.bytes()?;
                    let child = *usize::try_from(child.uint()?)
                        .ok()
                        .and_then(|index| frame.page.children.get(index))
                        .ok_or_else(|| corrupt("child index"))?;
                    self.budget.check_reference(*root, child)?;
                    let bounds = Bounds {
                        height: Some(*height - 1),
                        lower: lower.as_deref(),
                        upper: Some(upper),
                    };
                    let next = self.open_page(child, bounds, *depth + 1)?;
                    match lower {
                        Some(buf) => {
                            buf.clear();
                            buf.extend_from_slice(upper);
                        }
                        None => *lower = Some(upper.to_vec()),
                    }
                    if let Some(next) = next {
                        stack.push(next);
                    }
                }
            }
        }
        Ok(())
    }
}

/// Check that a page is a directory page and has the place that its parent says.
fn check_page(page: &CanonicalObject, bounds: Bounds<'_>) -> Result<()> {
    let body = cbor_view::admitted(&page.bytes)?;
    let (height, mut rows, fields) = match (page.kind, page.version) {
        (3, 1) => (0, body.array()?, 4),
        (4, 1) => {
            let [height, rows] = body.fields()?;
            (height.uint()?, rows.array()?, 2)
        }
        _ => return Err(corrupt("expected directory node")),
    };
    if (page.kind == 4) != (1..=16).contains(&height)
        || bounds.height.is_some_and(|expected| expected != height)
    {
        return Err(corrupt("directory height mismatch"));
    }
    let key = |row: cbor_view::Item<'_>| row.first_field(fields)?.bytes().map(<[u8]>::to_vec);
    let first = rows.next().transpose()?;
    let last = rows.last().transpose()?.or(first);
    let (first, last) = (first.map(key).transpose()?, last.map(key).transpose()?);
    if first.is_none() && (height > 0 || bounds.upper.is_some())
        || bounds
            .lower
            .is_some_and(|lower| first.as_deref() <= Some(lower))
        || bounds
            .upper
            .is_some_and(|upper| last.as_deref() != Some(upper))
    {
        return Err(corrupt("directory interval mismatch"));
    }
    Ok(())
}

impl<S: ObjectStore + ?Sized> ArchiveReader<'_, S> {
    /// Read everything once and list what is damaged, instead of stopping at the
    /// first damaged part as [`verify`](Self::verify) does.
    ///
    /// Nothing is trusted that did not pass its check. An error means that the
    /// survey is not complete, for example because of a limit.
    pub fn survey_damage(&self) -> Result<DamageSurvey> {
        let mut budget = Budget::new(self.limits().clone());
        let survey = std::cell::RefCell::new((DamageSurvey::default(), 0usize));
        let maximum = self.limits().max_memory_bytes / 2;
        let report = |path: &BorrowedPath, scope, error: &Error| {
            let mut survey = survey.borrow_mut();
            let (survey, memory) = &mut *survey;
            let entry = DamagedEntry {
                path: path.to_resource_path(),
                scope,
                reason: error.to_string(),
            };
            *memory += size_of::<DamagedEntry>()
                + entry.reason.len()
                + entry.path.iter().map(|name| name.len() + 24).sum::<usize>();
            survey.damaged.push(entry);
            if *memory > maximum {
                return Err(Error::Limit("damage survey memory"));
            }
            Ok(())
        };
        Walk {
            reader: self,
            budget: &mut budget,
            reserve: true,
            path: BorrowedPath::default(),
            visitor: &mut |path: &BorrowedPath, entry: EntryView<'_>, budget: &mut Budget| {
                let [_, kind, metadata, value] = entry.fields()?;
                let mut length = 0;
                if kind.uint()? == 0 {
                    length = value.fields::<3>()?[0].uint()?;
                    let mut hash = blake3::Hasher::new();
                    let digest = declared_digest(metadata)?;
                    let read = match digest {
                        Some(_) => self.read_entry_view(entry, 0, length, &mut hash, budget),
                        None => {
                            self.read_entry_view(entry, 0, length, &mut std::io::sink(), budget)
                        }
                    };
                    let read = read.and_then(|()| match digest {
                        Some(digest) if digest != hash.finalize().as_bytes() => {
                            Err(corrupt("whole-resource digest mismatch"))
                        }
                        _ => Ok(()),
                    });
                    match read {
                        Ok(()) => survey.borrow_mut().0.files += 1,
                        Err(error) if is_damage(&error) => {
                            return report(path, DamageScope::File, &error);
                        }
                        Err(error) => return Err(error),
                    }
                }
                let survey = &mut survey.borrow_mut().0;
                survey.entries += 1;
                survey.logical_bytes += length;
                Ok(())
            },
            damaged: &mut |path: &BorrowedPath, error: Error| {
                report(path, DamageScope::Directory, &error)
            },
        }
        .page(self.directory_root(), Bounds::default(), 0)?;
        Ok(survey.into_inner().0)
    }

    /// Visit what a survey found intact. More damage than it found is an error.
    pub(crate) fn visit_undamaged<
        F: FnMut(&BorrowedPath, EntryView<'_>, &mut Budget) -> Result<()>,
    >(
        &self,
        survey: &DamageSurvey,
        budget: &mut Budget,
        reserve: bool,
        visitor: &mut F,
    ) -> Result<()> {
        // No name contains a slash.
        let paths = |scope| -> HashSet<Vec<u8>> {
            let of_scope = survey.damaged.iter().filter(|entry| entry.scope == scope);
            of_scope.map(|entry| entry.path.join(&b'/')).collect()
        };
        let joined = |path: &BorrowedPath| path.to_resource_path().join(&b'/');
        let files = paths(DamageScope::File);
        let directories = paths(DamageScope::Directory);
        Walk {
            reader: self,
            budget,
            reserve,
            path: BorrowedPath::default(),
            visitor: &mut |path: &BorrowedPath, entry: EntryView<'_>, budget: &mut Budget| {
                if files.contains(&joined(path)) {
                    return Ok(());
                }
                visitor(path, entry, budget)
            },
            damaged: &mut |path: &BorrowedPath, error: Error| {
                if directories.contains(&joined(path)) {
                    return Ok(());
                }
                Err(error)
            },
        }
        .page(self.directory_root(), Bounds::default(), 0)
    }
}
fn declared_digest(metadata: cbor_view::Item<'_>) -> Result<Option<&[u8]>> {
    for pair in metadata.map()? {
        let (key, value) = pair?;
        if key.text()? == "byte_digest" {
            return value.bytes().map(Some);
        }
    }
    Ok(None)
}
