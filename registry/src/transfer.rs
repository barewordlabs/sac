//! Bounded readers and small concurrency and retry helpers.
use crate::{Error, Result};
use std::{
    io::{self, Read, Write},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

/// Counting adapter that enforces a byte cap on a stream, independent of any
/// length that a peer or a layout declared.
pub struct CappedReader<R> {
    inner: R,
    remaining: u64,
    cap: u64,
}

impl<R: Read> CappedReader<R> {
    #[must_use]
    pub fn new(inner: R, cap: u64) -> Self {
        Self {
            inner,
            remaining: cap,
            cap,
        }
    }
}

impl<R: Read> Read for CappedReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.remaining = self.remaining.checked_sub(count as u64).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("stream exceeded the {}-byte cap", self.cap),
            )
        })?;
        Ok(count)
    }
}

pub(crate) fn copy_bounded(input: impl Read, output: &mut impl Write, maximum: u64) -> Result<u64> {
    io::copy(&mut CappedReader::new(input, maximum), output).map_err(|error| {
        if error.kind() == io::ErrorKind::InvalidData {
            Error::Limit("transfer byte count")
        } else {
            Error::Io(error)
        }
    })
}

/// Requests that one transfer keeps in flight.
pub(crate) const CONNECTIONS: usize = 8;

/// Threads for work on many blobs. More would mostly wait for the filesystem.
pub(crate) const WORKERS: usize = 8;

/// Run `job` for every item on up to `workers` threads. The first error stops
/// workers from taking further items and is returned.
pub(crate) fn parallel<T: Sync>(
    items: &[T],
    workers: usize,
    job: impl Fn(&T) -> Result<()> + Sync,
) -> Result<()> {
    let workers = workers.min(items.len());
    if workers <= 1 {
        return items.iter().try_for_each(job);
    }
    let next = AtomicUsize::new(0);
    let failure = Mutex::new(None);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                while let Some(item) = items.get(next.fetch_add(1, Ordering::Relaxed)) {
                    if let Err(error) = job(item) {
                        next.store(items.len(), Ordering::Relaxed);
                        failure
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .get_or_insert(error);
                        return;
                    }
                }
            });
        }
    });
    failure
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .map_or(Ok(()), Err)
}

/// Delays between attempts: 250 ms, doubling to 8 s, with up to 25% jitter so
/// that clients which failed together do not return together.
pub(crate) fn backoff(attempt: u32) -> Duration {
    let base = 250u64 << attempt.min(5);
    let noise = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |now| u64::from(now.subsec_nanos()));
    Duration::from_millis(base + noise % (base / 4))
}
