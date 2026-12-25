//! Compaction of an open store.
use super::base::Base;
use super::*;
use crate::v1::native::{Compaction, CompactionBudget, CompactionStatistics};

impl MemtableStore {
    /// Write the current content to a new file without the pages that later
    /// checkpoints replaced, and put it in the place of the old one.
    ///
    /// Each checkpoint appends to the file. Its size, `file_bytes` in
    /// [`statistics`](Self::statistics), therefore grows also when the content
    /// does not. Call this when it is a few times `logical_bytes`, for example.
    /// It needs disk space for the new file until it returns.
    ///
    /// Reads, writes and checkpoints continue during the copy. Writes wait while
    /// the new file is flushed and takes the name of the old one. If checkpoints
    /// change too much meanwhile, a second copy holds them back, and writes wait
    /// only if they fill the memory or log limit. Snapshots continue to read the
    /// old file, whose space is free after the last of them is dropped.
    ///
    /// The store stays as it is if this fails before the replacement. A failure
    /// during it can leave either file in place, and the store must be opened
    /// again, as after a failed checkpoint.
    pub fn compact(&self) -> Result<CompactionStatistics> {
        let _only = self.shared.compaction.lock().map_err(|_| Error::Poisoned)?;
        // Deletions that wait in the tables free nothing yet.
        self.flush()?;
        let job = self.shared.prepare_compaction()?;
        match self.shared.replace_file(job, None) {
            Err(Error::Limit(_)) => {
                let exclusive = self
                    .shared
                    .maintenance
                    .lock()
                    .map_err(|_| Error::Poisoned)?;
                let job = self.shared.prepare_compaction()?;
                self.shared.replace_file(job, Some(exclusive))
            }
            result => result,
        }
    }
}
impl Shared {
    pub(super) fn prepare_compaction(&self) -> Result<Compaction> {
        let (mut job, limits) = {
            let checkpoint = self.checkpoint.lock().map_err(|_| Error::Poisoned)?;
            // The previous compaction can still be removing its old file.
            loop {
                let cleanup = checkpoint.store.compaction_cleanup_statistics();
                if cleanup.retained_inode_bytes == 0 || cleanup.error.is_some() {
                    break;
                }
                thread::sleep(Duration::from_millis(1));
            }
            (
                checkpoint.store.begin_compaction()?,
                checkpoint.options.limits.clone(),
            )
        };
        // A candidate that is complete is never discarded for a slow device.
        job.set_budget(CompactionBudget {
            max_pause: limits.max_elapsed,
            max_elapsed: limits.max_elapsed,
            max_temporary_bytes: limits.max_temp_bytes,
            ..CompactionBudget::default()
        })?;
        job.copy()?;
        Ok(job)
    }
    pub(super) fn replace_file(
        &self,
        job: Compaction,
        maintenance: Option<MutexGuard<'_, ()>>,
    ) -> Result<CompactionStatistics> {
        // A checkpoint pins the file after it publishes and shows the pin to
        // readers later. The file must not change in between.
        let _maintenance = match maintenance {
            Some(held) => held,
            None => self.maintenance.lock().map_err(|_| Error::Poisoned)?,
        };
        let mut checkpoint = self.checkpoint.lock().map_err(|_| Error::Poisoned)?;
        // An append checks that the pinned file still has its name.
        let _wal = self.wal.lock().map_err(|_| Error::Poisoned)?;
        self.state.lock().map_err(|_| Error::Poisoned)?.healthy()?;
        let replaced = checkpoint
            .store
            .finish_compaction_pinned(job)
            .and_then(|pin| {
                let snapshot = pin.reader().snapshot().ok_or(Error::Missing)?;
                let limits = checkpoint.options.limits.clone();
                let directory = ArchiveReader::open(&pin, snapshot, limits)?.directory_root();
                Ok(Base::new(pin, snapshot, directory))
            });
        let base = match replaced {
            Ok(base) => base,
            Err(error) => {
                // Before the replacement a failure leaves the store usable, and
                // its pin is still the named file.
                let pinned = self.state.lock().map_err(|_| Error::Poisoned)?.base.clone();
                if checkpoint.store.check_writable().is_err()
                    || verify_file_path(&pinned.reader.file, &self.path).is_err()
                {
                    self.poison(error.to_string());
                }
                return Err(error);
            }
        };
        checkpoint.directory = base.directory();
        let file_bytes = checkpoint.store.file_len();
        let statistics = checkpoint
            .store
            .last_compaction_statistics()
            .cloned()
            .unwrap_or_default();
        let previous = {
            let mut state = self.state.lock().map_err(|_| Error::Poisoned)?;
            state.stats.file_bytes = file_bytes;
            state.stats.compactions += 1;
            std::mem::replace(&mut state.base, base)
        };
        // Retiring the old pin can take time. Nobody waits for the state then.
        drop(previous);
        Ok(statistics)
    }
}
