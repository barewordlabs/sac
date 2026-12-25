//! Disposable bounded-memory closure metadata. Values have fixed width;
//! a fixed resident prefix handles small closures and overflow stays on disk.
use super::temporary::{FixedRecordStack, GraphTable, ReferenceTable};
use super::*;

pub(super) fn encode_ref(r: ObjectRef) -> [u8; 44] {
    let mut bytes = [0; 44];
    bytes[..32].copy_from_slice(&r.hash.0);
    bytes[32..40].copy_from_slice(&r.address.offset.to_le_bytes());
    bytes[40..].copy_from_slice(&r.address.length.to_le_bytes());
    bytes
}
pub(super) fn decode_ref(bytes: &[u8]) -> Result<ObjectRef> {
    if bytes.len() != 44 {
        return Err(corrupt("temporary object reference"));
    }
    Ok(ObjectRef {
        hash: ObjectHash(bytes[..32].try_into().unwrap()),
        address: ChunkAddress {
            offset: u64::from_le_bytes(bytes[32..40].try_into().unwrap()),
            length: u32::from_le_bytes(bytes[40..44].try_into().unwrap()),
        },
    })
}
pub(super) struct DiskRefs(pub(super) ReferenceTable, Option<LayoutRecords>);

// Rewrite provenance is uncommon and larger than an ordinary address. Keep
// its full digest in bounded records instead of widening every hash-table slot.
struct LayoutRecords {
    spilled: FixedRecordStack<40>,
    pending: Vec<[u8; 40]>,
}
impl LayoutRecords {
    const BATCH: usize = 64;
    fn new(budget: temporary::Budget) -> Result<Self> {
        Ok(Self {
            spilled: FixedRecordStack::with_budget(budget)?,
            pending: Vec::with_capacity(Self::BATCH),
        })
    }
    fn push(&mut self, value: &[u8; 40]) -> Result<u64> {
        if self.pending.len() == Self::BATCH {
            self.spilled.push_many(&self.pending)?;
            self.pending.clear();
        }
        let index = self.spilled.len() + self.pending.len() as u64;
        self.pending.push(*value);
        Ok(index)
    }
    fn read(&self, index: u64) -> Result<[u8; 40]> {
        if index < self.spilled.len() {
            return self.spilled.read(index);
        }
        usize::try_from(index - self.spilled.len())
            .ok()
            .and_then(|index| self.pending.get(index))
            .copied()
            .ok_or_else(|| corrupt("temporary layout index"))
    }
}
impl DiskRefs {
    pub(super) fn new() -> Result<Self> {
        let mut table = ReferenceTable::new()?;
        table.set_resident_memory_budget(DEFAULT_APPEND_INDEX_MEMORY_BYTES)?;
        Ok(Self(table, None))
    }
    pub(super) fn with_budget(resident: usize, budget: temporary::Budget) -> Self {
        Self(ReferenceTable::with_budget(resident, budget), None)
    }
    pub(super) fn disk_bytes(&self) -> Result<u64> {
        Ok(self.0.disk_bytes()? + self.1.as_ref().map_or(0, |rows| rows.spilled.disk_bytes()))
    }
    pub(super) fn get(&self, hash: ObjectHash) -> Result<Option<ObjectRef>> {
        self.0
            .get(&hash.0)?
            .map(|bytes| {
                if bytes.len() != 12 {
                    return Err(corrupt("temporary address length"));
                }
                Ok(ObjectRef {
                    hash,
                    address: ChunkAddress {
                        offset: u64::from_le_bytes(bytes[..8].try_into().unwrap()),
                        length: u32::from_le_bytes(bytes[8..].try_into().unwrap()),
                    },
                })
            })
            .transpose()
    }
    pub(super) fn insert_cancellable(
        &mut self,
        r: ObjectRef,
        cancelled: &impl Fn() -> bool,
    ) -> Result<()> {
        let mut address = [0; 12];
        address[..8].copy_from_slice(&r.address.offset.to_le_bytes());
        address[8..].copy_from_slice(&r.address.length.to_le_bytes());
        self.0.insert_cancellable(&r.hash.0, &address, cancelled)?;
        Ok(())
    }
}

// Kept in the same bounded/spilled table as append IDs. A full 44-byte
// parent occurrence key cannot alias the ordinary 32-byte canonical-ID keys.
// This is writer-local append provenance, never verified-layout cache status.
pub(super) fn rewrite_layout(children: &[ObjectRef]) -> [u8; 32] {
    // Feeding individual references keeps BLAKE3 on its scalar partial-block
    // path. Batch into bounded stack storage so full chunks can use SIMD,
    // without adding a retained writer buffer or per-layout allocation.
    let domain = b"SAC1/writer-rewrite-layout\0";
    let mut bytes = [0; 4096];
    bytes[..domain.len()].copy_from_slice(domain);
    bytes[domain.len()..domain.len() + 4].copy_from_slice(&(children.len() as u32).to_le_bytes());
    let mut end = domain.len() + 4;
    let mut hash = None;
    for child in children {
        if end + 44 > bytes.len() {
            hash.get_or_insert_with(blake3::Hasher::new)
                .update(&bytes[..end]);
            end = 0;
        }
        bytes[end..end + 44].copy_from_slice(&encode_ref(*child));
        end += 44;
    }
    match hash {
        Some(mut hash) => {
            hash.update(&bytes[..end]);
            *hash.finalize().as_bytes()
        }
        None => *blake3::hash(&bytes[..end]).as_bytes(),
    }
}

#[cfg(test)]
#[test]
fn batched_rewrite_layout_preserves_every_physical_reference() {
    for count in [0, 1, 22, 23, 24, 91, 92, 93, 94, 185, 186, 187, 4096] {
        let mut children: Vec<_> = (0..count)
            .map(|index| ObjectRef {
                hash: ObjectHash(*blake3::hash(&(index as u64).to_le_bytes()).as_bytes()),
                address: ChunkAddress {
                    offset: 12288 + index as u64 * 80,
                    length: 64 + index as u32,
                },
            })
            .collect();
        let expected = |children: &[ObjectRef]| {
            let mut hash = blake3::Hasher::new();
            hash.update(b"SAC1/writer-rewrite-layout\0");
            hash.update(&(children.len() as u32).to_le_bytes());
            for child in children {
                hash.update(&child.hash.0);
                hash.update(&child.address.offset.to_le_bytes());
                hash.update(&child.address.length.to_le_bytes());
            }
            *hash.finalize().as_bytes()
        };
        let original = rewrite_layout(&children);
        assert_eq!(original, expected(&children), "children={count}");
        if let Some(child) = children.last_mut() {
            child.address.offset += 8;
            assert_ne!(rewrite_layout(&children), original);
            assert_eq!(rewrite_layout(&children), expected(&children));
        }
    }
}
impl DiskRefs {
    pub(super) fn record_rewrite_layout(
        &mut self,
        parent: ObjectRef,
        children: &[ObjectRef],
    ) -> Result<()> {
        // Retain the full layout digest and physical-byte estimate in the
        // side records; the mixed index needs only an eight-byte record ID.
        let mut value = [0; 40];
        value[..32].copy_from_slice(&rewrite_layout(children));
        let child_bytes: u64 = children.iter().map(|r| u64::from(r.address.length)).sum();
        value[32..].copy_from_slice(&child_bytes.to_le_bytes());
        if self.1.is_none() {
            self.1 = Some(LayoutRecords::new(self.0.budget.clone())?);
        }
        let index = self.1.as_mut().unwrap().push(&value)?;
        self.0
            .insert_cancellable(&encode_ref(parent), &index.to_le_bytes(), &|| false)
    }
    pub(super) fn rewrite_layout(&self, parent: ObjectRef) -> Result<Option<([u8; 32], u64)>> {
        self.0
            .get(&encode_ref(parent))?
            .map(|value| {
                if value.len() != 8 {
                    return Err(corrupt("writer rewrite layout"));
                }
                let index = u64::from_le_bytes(value[..].try_into().unwrap());
                let value = self
                    .1
                    .as_ref()
                    .ok_or_else(|| corrupt("missing writer rewrite layouts"))?
                    .read(index)?;
                Ok((
                    value[..32].try_into().unwrap(),
                    u64::from_le_bytes(value[32..].try_into().unwrap()),
                ))
            })
            .transpose()
    }
}
pub(super) struct DiskStack<const BYTES: usize = 45> {
    entries: Option<FixedRecordStack<BYTES>>,
    resident: Vec<[u8; BYTES]>,
    resident_limit: u64,
    len: u64,
    budget: temporary::Budget,
    #[cfg(test)]
    spill_batches: u64,
    #[cfg(test)]
    refill_batches: u64,
}
const RESIDENT_STACK_FRAMES: u64 = 256;
impl<const BYTES: usize> DiskStack<BYTES> {
    pub(super) fn with_budget(resident_limit: u64, budget: temporary::Budget) -> Result<Self> {
        if resident_limit > RESIDENT_STACK_FRAMES
            || (resident_limit != 0 && (resident_limit < 4 || !resident_limit.is_power_of_two()))
        {
            return Err(Error::Limit("closure resident traversal frames"));
        }
        Ok(Self {
            entries: None,
            resident: Vec::new(),
            resident_limit,
            len: 0,
            budget,
            #[cfg(test)]
            spill_batches: 0,
            #[cfg(test)]
            refill_batches: 0,
        })
    }
    pub(super) fn push_record(&mut self, bytes: [u8; BYTES]) -> Result<()> {
        let next = self
            .len
            .checked_add(1)
            .ok_or(Error::Limit("closure traversal depth"))?;
        if self.resident_limit != 0 {
            // Keep a hot top with room on both sides of the spill boundary.
            // Moving the entire window makes a push/pop pair repeatedly
            // spill and refill it even when traversal depth never advances.
            if self.resident.len() as u64 == self.resident_limit {
                if self.entries.is_none() {
                    self.entries = Some(FixedRecordStack::with_budget(self.budget.clone())?);
                }
                let count = (self.resident_limit / 2).max(1) as usize;
                self.entries
                    .as_mut()
                    .unwrap()
                    .push_many(&self.resident[..count])?;
                let retained = self.resident.len() - count;
                self.resident.copy_within(count.., 0);
                self.resident.truncate(retained);
                #[cfg(test)]
                {
                    self.spill_batches += 1;
                }
            }
            self.resident.push(bytes);
        } else {
            if self.entries.is_none() {
                self.entries = Some(FixedRecordStack::with_budget(self.budget.clone())?);
            }
            self.entries.as_mut().unwrap().push(&bytes)?;
        }
        self.len = next;
        Ok(())
    }
    pub(super) fn pop_record(&mut self) -> Result<Option<[u8; BYTES]>> {
        if self.len == 0 {
            return Ok(None);
        }
        let next = self.len - 1;
        let bytes = if self.resident_limit != 0 {
            if self.resident.is_empty() {
                let count = self.len.min((self.resident_limit / 2).max(1)) as usize;
                let entries = self
                    .entries
                    .as_mut()
                    .ok_or_else(|| corrupt("temporary spilled traversal stack"))?;
                self.resident.resize(count, [0; BYTES]);
                let result = entries.pop_many(&mut self.resident);
                if let Err(error) = result {
                    self.resident.clear();
                    return Err(error);
                }
                #[cfg(test)]
                {
                    self.refill_batches += 1;
                }
            }
            *self
                .resident
                .last()
                .ok_or_else(|| corrupt("temporary resident traversal stack"))?
        } else {
            self.entries
                .as_mut()
                .ok_or_else(|| corrupt("temporary spilled traversal stack"))?
                .pop()?
                .ok_or_else(|| corrupt("temporary traversal stack"))?
        };
        if self.resident_limit != 0 {
            self.resident.pop();
        }
        self.len = next;
        Ok(Some(bytes))
    }
    fn disk_bytes(&self) -> Result<u64> {
        Ok(self
            .entries
            .as_ref()
            .map(FixedRecordStack::disk_bytes)
            .unwrap_or(0))
    }
}
impl DiskStack {
    pub(super) fn push(&mut self, r: ObjectRef, expanded: bool) -> Result<()> {
        let mut bytes = [0; 45];
        bytes[..44].copy_from_slice(&encode_ref(r));
        bytes[44] = expanded as u8;
        self.push_record(bytes)
    }
    pub(super) fn pop(&mut self) -> Result<Option<(ObjectRef, bool)>> {
        self.pop_record()?
            .map(|bytes| {
                let expanded = match bytes[44] {
                    0 => false,
                    1 => true,
                    _ => return Err(corrupt("temporary traversal record flag")),
                };
                Ok((decode_ref(&bytes[..44])?, expanded))
            })
            .transpose()
    }
}

/// Reusable closure copier for exports containing several selected roots.
/// Hash remapping, physical validation and retained-root counts share a
/// 16 MiB resident index budget and spill larger graphs to disposable files.
/// At most 1 MiB of active traversal parents are retained; when the destination
/// enables parallel preparation (`prepare_width() >= 2`), a bounded post-order
/// batch of at most 512 objects and at most half the index memory budget (capped
/// at 8 MiB) is compressed in parallel before sequential in-order writes. A
/// copier with disk-only metadata keeps neither parents nor write batches.
pub struct ClosureCopy {
    pub(super) copied: DiskRefs,
    pending: DiskStack,
    validated: GraphTable,
    retained: GraphTable,
    retained_roots: Vec<ObjectRef>,
    index_memory_budget: usize,
    budget: temporary::Budget,
}
impl ClosureCopy {
    const DEFAULT_INDEX_MEMORY_BYTES: usize = 16 * 1024 * 1024;
    /// A copier that keeps small graphs in memory and moves large ones to
    /// temporary files.
    pub fn new() -> Result<Self> {
        Self::new_with_stack_limit(RESIDENT_STACK_FRAMES, false)
    }
    /// Keep all traversal and remapping metadata on disk. A caller retaining
    /// another copier can use this for interleaved repairs without allocating
    /// a second resident graph prefix or resident traversal stack.
    pub fn new_spilled() -> Result<Self> {
        Self::new_with_stack_limit(0, true)
    }
    /// Partition a caller's aggregate traversal allowance between copiers.
    /// Each copier may retain this many pending frames and use this many
    /// validation frames concurrently. Disk-only metadata does not allocate
    /// resident remapping or validation-table prefixes. Limits are fixed at
    /// construction: zero or a power of two from 4 through 256 frames, so Vec
    /// growth also stays inside the requested per-stack allocation bound.
    pub fn new_with_stack_limit(resident_frames: u64, disk_only_metadata: bool) -> Result<Self> {
        Self::with_budget(
            resident_frames,
            disk_only_metadata,
            temporary::Budget::new(temporary::MAX_DISK),
        )
    }
    /// A copier that keeps its bookkeeping in temporary files of at most
    /// `max_bytes`.
    pub fn new_with_disk_budget(max_bytes: u64) -> Result<Self> {
        Self::with_budget(0, true, temporary::Budget::new(max_bytes))
    }
    fn with_budget(
        resident_frames: u64,
        disk_only_metadata: bool,
        budget: temporary::Budget,
    ) -> Result<Self> {
        let index_memory_budget = if disk_only_metadata {
            0
        } else {
            Self::DEFAULT_INDEX_MEMORY_BYTES
        };
        let mut copy = Self {
            copied: DiskRefs::with_budget(0, budget.clone()),
            pending: DiskStack::with_budget(resident_frames, budget.clone())?,
            validated: GraphTable::with_budget(0, budget.clone()),
            retained: GraphTable::with_budget(0, budget.clone()),
            retained_roots: Vec::new(),
            index_memory_budget: 0,
            budget,
        };
        copy.set_index_memory_budget(index_memory_budget)?;
        Ok(copy)
    }
    /// Bound resident remapping, validation, retained-root and active-cycle
    /// indexes together. Each receives one quarter of the allowance. Reducing
    /// it spills oversized tables without discarding authenticated identities.
    /// Stack frames and the at-most-1-MiB parent cache have separate bounds.
    pub fn set_index_memory_budget(&mut self, bytes: usize) -> Result<()> {
        let per_table = bytes / 4;
        self.copied.0.set_resident_memory_budget(per_table)?;
        self.validated.set_resident_memory_budget(per_table)?;
        self.retained.set_resident_memory_budget(per_table)?;
        self.index_memory_budget = bytes;
        Ok(())
    }
    /// Conservative resident allocation charge between copy operations.
    pub fn index_memory_bytes(&self) -> usize {
        self.copied.0.resident_memory_bytes()
            + self.validated.resident_memory_bytes()
            + self.retained.resident_memory_bytes()
    }
    pub(super) fn mark_validated(
        &mut self,
        reference: ObjectRef,
        cancelled: &impl Fn() -> bool,
    ) -> Result<()> {
        self.validated
            .insert_cancellable(&encode_ref(reference), &[], cancelled)?;
        Ok(())
    }
    pub(super) fn rehint(&self, reference: ObjectRef) -> Result<Option<ObjectRef>> {
        if self.validated.get(&encode_ref(reference))?.is_none() {
            return Ok(None);
        }
        self.copied.get(reference.hash)
    }
    pub(super) fn has_no_children(&self, hash: ObjectHash) -> Result<bool> {
        // Hash keys (32 bytes) are disjoint from physical-validation keys
        // (44 bytes). The existing bounded table also retains this immutable
        // canonical property without keeping decoded payloads resident.
        Ok(self.validated.get(&hash.0)?.as_deref() == Some(&[0]))
    }
    /// Temporary disk space in use.
    pub fn disk_bytes(&self) -> Result<u64> {
        Ok(self.copied.disk_bytes()?
            + self.pending.disk_bytes()?
            + self.validated.disk_bytes()?
            + self.retained.disk_bytes()?)
    }
    pub(super) fn temporary_budget(&self) -> temporary::Budget {
        self.budget.clone()
    }
    pub(super) fn attach_aggregate_budget(&self, budget: temporary::Budget) -> Result<()> {
        self.budget.attach_aggregate(budget)
    }
    /// Temporary disk space and its reads and writes.
    pub fn temporary_statistics(&self) -> super::TemporaryIoStatistics {
        self.budget.statistics()
    }
    /// Track at most eight selected target component roots across projections.
    /// Adds precede releases, so unchanged DAG subtrees are not revisited. Returns
    /// at most 512 objects whose final root-reachability count became zero;
    /// callers can account their obsolete public representations as tail garbage.
    /// The first call seeds the roots and returns no removals. Refcounts and the
    /// traversal stack spill under this copier's existing aggregate scratch quota.
    /// Roots must already be authenticated by this copier or candidate validation.
    /// Any failure (including cancellation/large removal) invalidates this tracker:
    /// abandon the candidate rather than retrying with its partially changed counts.
    pub fn update_retained_roots<S: ObjectStore + ?Sized>(
        &mut self,
        target: &S,
        roots: &[ObjectRef],
        cancelled: &impl Fn() -> bool,
    ) -> Result<Vec<ObjectRef>> {
        if roots.len() > 8 {
            return Err(Error::Limit("selected component roots"));
        }
        let mut removed = Vec::new();
        let mut stack = DiskStack::with_budget(self.pending.resident_limit, self.budget.clone())?;
        for (add, root) in roots
            .iter()
            .map(|r| (true, *r))
            .chain(self.retained_roots.iter().map(|r| (false, *r)))
        {
            stack.push(root, false)?;
            while let Some((reference, _)) = stack.pop()? {
                if cancelled() {
                    return Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into());
                }
                let previous = self.retained.get(&reference.hash.0)?;
                let count = previous.as_ref().map_or(0, |value| {
                    u64::from_le_bytes(value[..8].try_into().unwrap())
                });
                let next = if add {
                    count.checked_add(1)
                } else {
                    count.checked_sub(1)
                }
                .ok_or_else(|| corrupt("selected component reference count"))?;
                self.retained.insert_cancellable(
                    &reference.hash.0,
                    &next.to_le_bytes(),
                    cancelled,
                )?;
                if add && count > 0 || !add && next > 0 {
                    continue;
                }
                if !add {
                    if removed.len() == 512 {
                        return Err(Error::Limit("selected component removals"));
                    }
                    removed.push(reference);
                }
                // Copying already authenticated this immutable canonical leaf.
                // It has no outgoing counts to update. Avoid reading and
                // hashing large byte payloads again merely to discover that.
                if self.has_no_children(reference.hash)? {
                    continue;
                }
                let object = target.get_verified_shared(reference)?;
                for child in object.children.iter().rev() {
                    stack.push(*child, false)?;
                }
            }
        }
        self.retained_roots = roots.to_vec();
        Ok(removed)
    }
    /// Copy an object and everything that it reaches. Objects that an earlier
    /// call copied are reused.
    pub fn copy_root<S: ObjectStore + ?Sized, D: ObjectStore + ?Sized>(
        &mut self,
        source: &S,
        destination: &mut D,
        root: ObjectRef,
    ) -> Result<ObjectRef> {
        self.copy_root_reusing(source, destination, root, |_, _| Ok(None))
    }
    /// Copy staged parents while reusing authenticated durable boundaries.
    /// The resolver must attest the entire source subtree through a retained
    /// generation capability (NativeStore::rehint), not a hash-only lookup.
    /// It is called for each distinct physical reference before content dedup.
    pub fn copy_root_reusing<S: ObjectStore + ?Sized, D: ObjectStore + ?Sized>(
        &mut self,
        source: &S,
        destination: &mut D,
        root: ObjectRef,
        resolve: impl FnMut(&D, ObjectRef) -> Result<Option<ObjectRef>>,
    ) -> Result<ObjectRef> {
        self.copy_root_reusing_cancellable(source, destination, root, resolve, &|| false)
    }
    /// Like [`Self::copy_root`], and stops when `cancelled` returns true.
    pub fn copy_root_cancellable<S: ObjectStore + ?Sized, D: ObjectStore + ?Sized>(
        &mut self,
        source: &S,
        destination: &mut D,
        root: ObjectRef,
        cancelled: &impl Fn() -> bool,
    ) -> Result<ObjectRef> {
        self.copy_root_reusing_cancellable(source, destination, root, |_, _| Ok(None), cancelled)
    }
    /// [`Self::copy_root_reusing`] with cooperative cancellation. The same
    /// attestation rule applies to `resolve`.
    pub fn copy_root_reusing_cancellable<S: ObjectStore + ?Sized, D: ObjectStore + ?Sized>(
        &mut self,
        source: &S,
        destination: &mut D,
        root: ObjectRef,
        resolve: impl FnMut(&D, ObjectRef) -> Result<Option<ObjectRef>>,
        cancelled: &impl Fn() -> bool,
    ) -> Result<ObjectRef> {
        self.copy_root_observing(source, destination, root, resolve, |_, _| {}, cancelled)
    }

    fn commit_verified<D: ObjectStore + ?Sized>(
        &mut self,
        destination: &mut D,
        key: &[u8; 44],
        reference: ObjectRef,
        verified: &VerifiedObject,
        copied: &mut impl FnMut(&D, ObjectRef),
        cancelled: &impl Fn() -> bool,
    ) -> Result<()> {
        let object = verified.object();
        if self.copied.get(reference.hash)?.is_none() {
            let children = object
                .children
                .iter()
                .map(|child| {
                    self.copied
                        .get(child.hash)?
                        .ok_or_else(|| corrupt("closure child missing"))
                })
                .collect::<Result<Vec<_>>>()?;
            let rewritten = destination.put_verified(verified, &children)?;
            if rewritten.hash != reference.hash {
                return Err(corrupt("copy identity"));
            }
            if children.is_empty() {
                self.validated
                    .insert_cancellable(&reference.hash.0, &[0], cancelled)?;
            }
            self.copied.insert_cancellable(rewritten, cancelled)?;
            copied(destination, rewritten);
        }
        self.validated.insert_cancellable(key, &[], cancelled)?;
        Ok(())
    }

    fn flush_batch<D: ObjectStore + ?Sized>(
        &mut self,
        destination: &mut D,
        batch: &mut CopyBatch,
        copied: &mut impl FnMut(&D, ObjectRef),
        cancelled: &impl Fn() -> bool,
    ) -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        if cancelled() {
            batch.clear();
            return Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into());
        }
        let result = (|| {
            if batch.writes.len() >= 2 {
                destination.prepare_verified(&mut batch.writes)?;
            }
            for step in &batch.steps {
                if cancelled() {
                    return Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into());
                }
                match step {
                    BatchStep::Write {
                        key,
                        reference,
                        write_index,
                    } => {
                        self.commit_verified(
                            destination,
                            key,
                            *reference,
                            &batch.writes[*write_index],
                            copied,
                            cancelled,
                        )?;
                    }
                    BatchStep::Reused { key, rewritten } => {
                        self.copied.insert_cancellable(*rewritten, cancelled)?;
                        copied(destination, *rewritten);
                        self.validated.insert_cancellable(key, &[], cancelled)?;
                    }
                    BatchStep::ValidatedOnly { key } => {
                        self.validated.insert_cancellable(key, &[], cancelled)?;
                    }
                }
            }
            Ok(())
        })();
        batch.clear();
        result
    }

    /// Report each completed destination subtree. The callback may retain a
    /// placement hint, but readers must still check their own file identity
    /// and committed extent. A callback does not indicate a durable commit.
    pub fn copy_root_observing<S: ObjectStore + ?Sized, D: ObjectStore + ?Sized>(
        &mut self,
        source: &S,
        destination: &mut D,
        root: ObjectRef,
        mut resolve: impl FnMut(&D, ObjectRef) -> Result<Option<ObjectRef>>,
        mut copied: impl FnMut(&D, ObjectRef),
        cancelled: &impl Fn() -> bool,
    ) -> Result<ObjectRef> {
        // Validate each physical occurrence and copy in the same postorder
        // traversal. A canonical-ID hit never skips a new occurrence's edges.
        // In particular, large childless byte frames are read only once.
        let mut active = GraphTable::with_budget(0, self.budget.clone());
        active.set_resident_memory_budget(self.index_memory_budget / 4)?;
        // The parents that the traversal is inside, newest last. A parent
        // returns after all its children; keeping it here avoids a second
        // read and authentication when the source cache has released it.
        // The retained canonical bytes have a fixed limit, and a copier with
        // disk-only metadata retains none.
        const RETAINED_PARENT_BYTES: usize = 1024 * 1024;
        let retain = if self.index_memory_budget == 0 {
            0
        } else {
            RETAINED_PARENT_BYTES
        };
        let batch_max_bytes = (self.index_memory_budget / 2).min(CopyBatch::MAX_BYTES);
        let batch_enabled = destination.prepare_width() >= 2 && batch_max_bytes > 0;
        let mut batch = CopyBatch::new();
        let mut parents = std::collections::VecDeque::<(ObjectRef, VerifiedObject)>::new();
        let mut parent_bytes = 0usize;
        let result = (|| {
            self.pending.push(root, false)?;
            while let Some((reference, expanded)) = self.pending.pop()? {
                if cancelled() {
                    return Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into());
                }
                let key = encode_ref(reference);
                if !expanded {
                    if (self.validated.get(&key)?.is_some() || batch.pending_keys.contains(&key))
                        && (self.copied.get(reference.hash)?.is_some()
                            || batch.pending_hashes.contains(&reference.hash))
                    {
                        continue;
                    }
                    if active.get(&key)?.is_some() {
                        return Err(corrupt("physical child cycle"));
                    }
                    if batch.pending_hashes.contains(&reference.hash) {
                        self.flush_batch(destination, &mut batch, &mut copied, cancelled)?;
                    }
                    if let Some(rewritten) = resolve(destination, reference)? {
                        if rewritten.hash != reference.hash {
                            return Err(corrupt("reused closure identity"));
                        }
                        destination.validate_reference(rewritten)?;
                        if batch_enabled && !batch.is_empty() {
                            batch.pending_hashes.insert(rewritten.hash);
                            batch.pending_keys.insert(key);
                            batch.steps.push(BatchStep::Reused { key, rewritten });
                            if batch.steps.len() >= CopyBatch::MAX_STEPS {
                                self.flush_batch(destination, &mut batch, &mut copied, cancelled)?;
                            }
                        } else {
                            self.copied.insert_cancellable(rewritten, cancelled)?;
                            copied(destination, rewritten);
                            self.validated.insert_cancellable(&key, &[], cancelled)?;
                        }
                        continue;
                    }
                }
                let retained = if expanded
                    && parents
                        .back()
                        .is_some_and(|(parent, _)| *parent == reference)
                {
                    let (_, verified) = parents.pop_back().unwrap();
                    parent_bytes -= verified.object().canonical_len();
                    Some(verified)
                } else {
                    None
                };
                let verified = match retained {
                    Some(verified) => verified,
                    None => source.verified_object(reference)?,
                };
                if !expanded {
                    let object = verified.object();
                    validate_core_edges(object, |child| {
                        if cancelled() {
                            return Err(
                                std::io::Error::from(std::io::ErrorKind::Interrupted).into()
                            );
                        }
                        source.get_verified_shared(child)
                    })?;
                    if !object.children.is_empty() {
                        active.insert_cancellable(&key, &[1], cancelled)?;
                        self.pending.push(reference, true)?;
                        for child in object.children.iter().rev() {
                            self.pending.push(*child, false)?;
                        }
                        let size = object.canonical_len();
                        if size <= retain {
                            parent_bytes += size;
                            parents.push_back((reference, verified));
                            while parent_bytes > retain {
                                let Some((_, oldest)) = parents.pop_front() else {
                                    break;
                                };
                                parent_bytes -= oldest.object().canonical_len();
                            }
                        }
                        continue;
                    }
                }
                // All strong child occurrences passed their own admission before
                // this canonical deduplication. Only completed subtrees enter the
                // reusable physical-validation table.
                let already_copied = batch.pending_hashes.contains(&reference.hash)
                    || self.copied.get(reference.hash)?.is_some();
                if batch_enabled {
                    if !already_copied {
                        let size = verified.object().canonical_len();
                        if size > batch_max_bytes {
                            self.flush_batch(destination, &mut batch, &mut copied, cancelled)?;
                            self.commit_verified(
                                destination,
                                &key,
                                reference,
                                &verified,
                                &mut copied,
                                cancelled,
                            )?;
                        } else {
                            if !batch.is_empty() && batch.bytes + size > batch_max_bytes {
                                self.flush_batch(destination, &mut batch, &mut copied, cancelled)?;
                            }
                            let write_index = batch.writes.len();
                            batch.writes.push(verified);
                            batch.bytes += size;
                            batch.pending_hashes.insert(reference.hash);
                            batch.pending_keys.insert(key);
                            batch.steps.push(BatchStep::Write {
                                key,
                                reference,
                                write_index,
                            });
                            if batch.steps.len() >= CopyBatch::MAX_STEPS
                                || batch.bytes >= batch_max_bytes
                            {
                                self.flush_batch(destination, &mut batch, &mut copied, cancelled)?;
                            }
                        }
                    } else if !batch.is_empty() {
                        batch.pending_keys.insert(key);
                        batch.steps.push(BatchStep::ValidatedOnly { key });
                        if batch.steps.len() >= CopyBatch::MAX_STEPS {
                            self.flush_batch(destination, &mut batch, &mut copied, cancelled)?;
                        }
                    } else {
                        self.validated.insert_cancellable(&key, &[], cancelled)?;
                    }
                } else if !already_copied {
                    self.commit_verified(
                        destination,
                        &key,
                        reference,
                        &verified,
                        &mut copied,
                        cancelled,
                    )?;
                } else {
                    self.validated.insert_cancellable(&key, &[], cancelled)?;
                }
            }
            self.flush_batch(destination, &mut batch, &mut copied, cancelled)?;
            self.copied
                .get(root.hash)?
                .ok_or_else(|| corrupt("copied root missing"))
        })();
        if result.is_err() {
            // A failed source or cancellation must not leave ancestor frames to
            // be consumed by the next selected root. Completed mappings remain
            // reusable; the failed subtree never received validation authority.
            self.pending =
                DiskStack::with_budget(self.pending.resident_limit, self.budget.clone())?;
        }
        result
    }
}

enum BatchStep {
    Write {
        key: [u8; 44],
        reference: ObjectRef,
        write_index: usize,
    },
    Reused {
        key: [u8; 44],
        rewritten: ObjectRef,
    },
    ValidatedOnly {
        key: [u8; 44],
    },
}

struct CopyBatch {
    steps: Vec<BatchStep>,
    writes: Vec<VerifiedObject>,
    bytes: usize,
    pending_hashes: std::collections::HashSet<ObjectHash>,
    pending_keys: std::collections::HashSet<[u8; 44]>,
}

impl CopyBatch {
    const MAX_STEPS: usize = 512;
    const MAX_BYTES: usize = 8 * 1024 * 1024;

    fn new() -> Self {
        Self {
            steps: Vec::new(),
            writes: Vec::new(),
            bytes: 0,
            pending_hashes: std::collections::HashSet::new(),
            pending_keys: std::collections::HashSet::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    fn clear(&mut self) {
        self.steps.clear();
        self.writes.clear();
        self.bytes = 0;
        self.pending_hashes.clear();
        self.pending_keys.clear();
    }
}

#[cfg(test)]
mod compact_reference_tests {
    use super::*;

    fn reference(ordinal: u64) -> ObjectRef {
        ObjectRef {
            hash: ObjectHash::digest(&ordinal.to_le_bytes()),
            address: ChunkAddress {
                offset: 128 + ordinal * 64,
                length: 64,
            },
        }
    }

    #[test]
    fn addresses_and_full_layouts_survive_spill_growth_and_record_boundaries() {
        let budget = temporary::Budget::new(2 << 20);
        let mut refs = DiskRefs::with_budget(8, budget.clone());
        for ordinal in 0..5000 {
            let parent = reference(ordinal);
            let child = reference(ordinal + 10000);
            refs.insert_cancellable(parent, &|| false).unwrap();
            refs.record_rewrite_layout(parent, &[child]).unwrap();
        }
        for ordinal in 0..5000 {
            let parent = reference(ordinal);
            let child = reference(ordinal + 10000);
            assert_eq!(refs.get(parent.hash).unwrap(), Some(parent));
            assert_eq!(
                refs.rewrite_layout(parent).unwrap(),
                Some((rewrite_layout(&[child]), 64))
            );
            let mut relocated = parent;
            relocated.address.offset += 8;
            assert!(refs.rewrite_layout(relocated).unwrap().is_none());
        }
        assert_eq!(refs.disk_bytes().unwrap(), budget.used());
        assert!(budget.used() < 16384 * 96);
        drop(refs);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn failed_record_flush_keeps_the_pending_layouts_readable_and_budgeted() {
        let budget = temporary::Budget::new(64 * 40 - 1);
        let mut refs = DiskRefs::with_budget(2048, budget.clone());
        let child = reference(10000);
        for ordinal in 0..64 {
            refs.record_rewrite_layout(reference(ordinal), &[child])
                .unwrap();
        }
        assert!(refs.record_rewrite_layout(reference(64), &[child]).is_err());
        assert_eq!(budget.used(), 0);
        for ordinal in 0..64 {
            assert_eq!(
                refs.rewrite_layout(reference(ordinal)).unwrap(),
                Some((rewrite_layout(&[child]), 64))
            );
        }
        assert!(refs.rewrite_layout(reference(64)).unwrap().is_none());
        budget.set_limit(64 * 40).unwrap();
        refs.record_rewrite_layout(reference(64), &[child]).unwrap();
        assert_eq!(budget.used(), 64 * 40);
        assert_eq!(
            refs.rewrite_layout(reference(0)).unwrap(),
            refs.rewrite_layout(reference(64)).unwrap()
        );
        drop(refs);
        assert_eq!(budget.used(), 0);
    }
}
