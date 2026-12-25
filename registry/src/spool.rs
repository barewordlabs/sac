//! Keeps what a listing reads from a remote archive in a temporary file.
use sac::{Error, ReadAt, Result};
use std::{
    fs::File,
    io::{Seek, SeekFrom, Write},
    sync::{Mutex, PoisonError},
};

const BLOCK: u64 = 64 << 10;
/// 8 MiB, which one range request can carry.
const LARGEST: usize = 128;

/// The directory of an archive can be scattered over all of it. Reading each
/// part on its own costs one round trip for each, and reading ahead repeats
/// bytes. This source requests no byte twice, and each request fetches as much
/// as all earlier ones together, up to a limit. A small listing thus stays
/// small, and the largest one costs no more than fetching the archive.
pub(crate) struct Spool<S> {
    source: S,
    length: u64,
    file: File,
    blocks: Mutex<Blocks>,
}

struct Blocks {
    /// Compact bitset: one bit per `BLOCK`-sized chunk.
    present: Vec<u64>,
    total: usize,
    count: usize,
}

impl Blocks {
    fn new(total: usize) -> Self {
        Self {
            present: vec![0; total.div_ceil(64)],
            total,
            count: 0,
        }
    }

    fn is_present(&self, block: usize) -> bool {
        (self.present[block / 64] & (1u64 << (block % 64))) != 0
    }

    fn mark(&mut self, start: usize, end: usize) {
        for block in start..end {
            self.present[block / 64] |= 1u64 << (block % 64);
        }
        self.count += end - start;
    }
}

impl<S: ReadAt> Spool<S> {
    pub(crate) fn new(source: S, maximum: u64) -> crate::Result<Self> {
        let length = source.len()?;
        if length > maximum {
            return Err(crate::Error::Limit("archive size (see --max-bytes)"));
        }
        let blocks = usize::try_from(length.div_ceil(BLOCK))
            .map_err(|_| crate::Error::Limit("archive size"))?;
        Ok(Self {
            source,
            length,
            file: tempfile::tempfile()?,
            blocks: Mutex::new(Blocks::new(blocks)),
        })
    }

    /// Fetch a missing block with its missing neighbors.
    fn load(&self, blocks: &mut Blocks, block: usize) -> Result<()> {
        let wanted = blocks.count.clamp(1, LARGEST);
        let window = block - block % wanted;
        let missing = |row: &usize| !blocks.is_present(*row);
        let start = (window..block).rev().take_while(missing).last();
        let start = start.unwrap_or(block);
        let end = (window + wanted).min(blocks.total);
        let end = start + (start..end).take_while(missing).count();
        let offset = start as u64 * BLOCK;
        let length = (end as u64 * BLOCK).min(self.length) - offset;
        let mut data = vec![0; length as usize];
        self.source.read_exact_at(offset, &mut data)?;
        (&self.file).seek(SeekFrom::Start(offset))?;
        (&self.file).write_all(&data)?;
        blocks.mark(start, end);
        Ok(())
    }
}

impl<S: ReadAt> ReadAt for Spool<S> {
    fn len(&self) -> Result<u64> {
        Ok(self.length)
    }

    fn read_exact_at(&self, offset: u64, bytes: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(bytes.len() as u64)
            .filter(|end| *end <= self.length)
            .ok_or_else(|| Error::Corrupt("short positional read".into()))?;
        if bytes.is_empty() {
            return Ok(());
        }
        let mut blocks = self.blocks.lock().unwrap_or_else(PoisonError::into_inner);
        for block in offset / BLOCK..end.div_ceil(BLOCK) {
            if !blocks.is_present(block as usize) {
                self.load(&mut blocks, block as usize)?;
            }
        }
        self.file.read_exact_at(offset, bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::noise;
    use std::cell::{Cell, RefCell};

    /// Records every request, and can fail the next one.
    struct Source {
        data: Vec<u8>,
        requests: RefCell<Vec<(u64, usize)>>,
        fail: Cell<bool>,
    }

    impl ReadAt for Source {
        fn len(&self) -> Result<u64> {
            Ok(self.data.len() as u64)
        }
        fn read_exact_at(&self, offset: u64, bytes: &mut [u8]) -> Result<()> {
            if self.fail.take() {
                return Err(std::io::Error::other("interrupted").into());
            }
            self.requests.borrow_mut().push((offset, bytes.len()));
            self.data.read_exact_at(offset, bytes)
        }
    }

    fn spool(length: usize) -> Spool<Source> {
        Spool::new(
            Source {
                data: noise(7, length),
                requests: RefCell::default(),
                fail: Cell::new(false),
            },
            1 << 30,
        )
        .unwrap()
    }

    #[test]
    fn scattered_reads_are_exact_and_request_no_byte_twice() {
        let length = (40 << 20) + 12_345;
        let spool = spool(length);
        let mut random = 1u64;
        for _ in 0..6000 {
            random = random
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let size = (random >> 20) as usize % 200_000;
            let offset = (random >> 33) as usize % (length - size);
            let mut bytes = vec![0; size];
            spool.read_exact_at(offset as u64, &mut bytes).unwrap();
            assert!(bytes == spool.source.data[offset..offset + size]);
        }
        let mut requests = spool.source.requests.borrow().clone();
        // Fragments can remain between windows, but round trips do not grow
        // with the number of reads.
        assert!(requests.len() < 60, "{} requests", requests.len());
        requests.sort_unstable();
        for pair in requests.windows(2) {
            assert!(pair[0].0 + pair[0].1 as u64 <= pair[1].0);
        }
        assert_eq!(requests.iter().map(|row| row.1).sum::<usize>(), length);
    }

    #[test]
    fn small_reads_stay_small_and_ends_are_checked() {
        let spool = spool((1 << 30) / 64 + 5);
        let length = spool.len().unwrap();
        let mut last = [0; 5];
        spool.read_exact_at(length - 5, &mut last).unwrap();
        spool.read_exact_at(0, &mut last).unwrap();
        let total: usize = spool.source.requests.borrow().iter().map(|row| row.1).sum();
        assert!(total <= 3 * BLOCK as usize, "{total}");
        assert!(spool.read_exact_at(length - 4, &mut last).is_err());
        assert!(spool.read_exact_at(u64::MAX, &mut last).is_err());
        spool.read_exact_at(length, &mut []).unwrap();
        assert!(
            super::Spool::new(Vec::new(), 1024)
                .unwrap()
                .is_empty()
                .unwrap()
        );
    }

    #[test]
    fn rejects_sources_exceeding_maximum_before_allocating() {
        struct Huge;
        impl ReadAt for Huge {
            fn len(&self) -> Result<u64> {
                Ok(1u64 << 50)
            }
            fn read_exact_at(&self, _: u64, _: &mut [u8]) -> Result<()> {
                unreachable!()
            }
        }
        assert!(matches!(
            super::Spool::new(Huge, 1 << 30),
            Err(crate::Error::Limit(_))
        ));
    }

    #[test]
    fn a_failed_request_leaves_nothing_behind() {
        let spool = spool(300_000);
        spool.source.fail.set(true);
        let mut bytes = vec![0; 1000];
        assert!(spool.read_exact_at(100_000, &mut bytes).is_err());
        spool.read_exact_at(100_000, &mut bytes).unwrap();
        assert!(bytes == spool.source.data[100_000..101_000]);
    }
}
