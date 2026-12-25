//! What same-file maintenance needs to finish after a crash. It is inside the
//! file that it changes, so it goes wherever the file goes: nothing has to be
//! found, matched or cleaned up.
//!
//! The first page of a live file is zero from offset 128, and every reader
//! checks that. During a change of data in place, a [`Note`] is there. It says
//! where the journal is, after the end of the data. All readers therefore reject
//! a file that is half changed, also those that know nothing of this. The next
//! writer completes the change, removes the note and cuts the journal off.
//!
//! The journal of an in-place compaction has these parts, each at a multiple of
//! 4096: a [`Slide`], one row for each frame that stays, and two places for a
//! [`Redo`]. A redo record is in the first one or the second one by turns. So the
//! previous one is intact until the next one is durable, and the newest valid
//! one says how far the change is.
use super::*;

const NOTE: u64 = wire::PREAMBLE_SIZE as u64;
const NOTE_SIZE: usize = 128;
const PAGE: u64 = 4096;
pub(super) const ROW: usize = 52;
/// Not a multiple of 8, so no scan for frames takes the payload for some.
const REDO_HEADER: usize = 84;

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}
/// The first possible offset of a journal in a file of this length.
pub(super) fn after(length: u64) -> Result<u64> {
    length
        .checked_next_multiple_of(PAGE)
        .ok_or(Error::Limit("maintenance journal extent"))
}
pub(super) fn random() -> Result<[u8; 16]> {
    let mut bytes = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Work {
    /// Frames move to the front. The journal has all parts.
    Slide = 1,
    /// One unused frame is replaced. The journal is one redo record.
    Reuse = 2,
    /// The change is complete, except that the file ends too late.
    Truncate = 3,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Note {
    pub work: Work,
    /// Random. The parts of the journal repeat it.
    pub id: [u8; 16],
    /// Offset of the journal.
    pub at: u64,
    /// Length of the file without the journal.
    pub length: u64,
}
pub(super) enum Found {
    Nothing,
    Note(Note),
    /// A crash during the write of a note, or damage. The note is durable before
    /// the change starts, and goes after it is, so the data is intact then.
    Damaged,
}
impl Note {
    pub(super) fn read(file: &File) -> Result<Found> {
        let mut bytes = [0; NOTE_SIZE];
        read_at(file, &mut bytes, NOTE)?;
        if bytes == [0; NOTE_SIZE] {
            return Ok(Found::Nothing);
        }
        let work = match bytes[8] {
            1 => Work::Slide,
            2 => Work::Reuse,
            3 => Work::Truncate,
            _ => return Ok(Found::Damaged),
        };
        let note = Self {
            work,
            id: bytes[16..32].try_into().unwrap(),
            at: u64_at(&bytes, 32),
            length: u64_at(&bytes, 40),
        };
        Ok(if note.encode() == bytes {
            Found::Note(note)
        } else {
            Found::Damaged
        })
    }
    fn encode(&self) -> [u8; NOTE_SIZE] {
        let mut bytes = [0; NOTE_SIZE];
        bytes[..8].copy_from_slice(&wire::MAINTENANCE_MAGIC);
        bytes[8] = self.work as u8;
        bytes[16..32].copy_from_slice(&self.id);
        bytes[32..40].copy_from_slice(&self.at.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.length.to_le_bytes());
        let digest = domain_hash(b"SAC1/maintenance\0", &bytes[..96]);
        bytes[96..].copy_from_slice(&digest.0);
        bytes
    }
    pub(super) fn write(&self, file: &mut File) -> Result<()> {
        write_at(file, &self.encode(), NOTE)
    }
    pub(super) fn clear(file: &mut File) -> Result<()> {
        write_at(file, &[0; NOTE_SIZE], NOTE)
    }
}
/// A live file as it is without its note.
pub(super) struct WithoutNote<'a>(pub &'a File);
impl ReadAt for WithoutNote<'_> {
    fn len(&self) -> Result<u64> {
        Ok(self.0.metadata()?.len())
    }
    fn read_exact_at(&self, offset: u64, bytes: &mut [u8]) -> Result<()> {
        read_at(self.0, bytes, offset)?;
        let clip = |at: u64| at.saturating_sub(offset).min(bytes.len() as u64) as usize;
        let note = clip(NOTE)..clip(NOTE + NOTE_SIZE as u64);
        bytes[note].fill(0);
        Ok(())
    }
}

/// An in-place compaction. Each row has a reference to a frame and its new
/// offset, in the order of the file.
#[derive(Clone, Debug)]
pub(super) struct Slide {
    pub id: [u8; 16],
    pub at: u64,
    pub old: wire::Preamble,
    pub new: wire::Preamble,
    /// The commit at its new place.
    pub root: ObjectRef,
    /// Generation of the first publication afterwards.
    pub generation: u64,
    pub rows: u64,
    pub rows_hash: [u8; 32],
    /// End of the moved frames, and of the file before the change.
    pub end: u64,
    pub original_end: u64,
    /// Bytes to move at a time, and the most that one redo record can have.
    pub batch: u64,
    pub capacity: u64,
}
impl Slide {
    const SIZE: usize = PAGE as usize;
    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(Self::SIZE);
        bytes.extend(b"SAC1SLID");
        bytes.extend(self.id);
        bytes.extend(self.at.to_le_bytes());
        bytes.extend(self.old.encode());
        bytes.extend(self.new.encode());
        bytes.extend(spill::encode_ref(self.root));
        for value in [
            self.generation,
            self.rows,
            self.end,
            self.original_end,
            self.batch,
            self.capacity,
        ] {
            bytes.extend(value.to_le_bytes());
        }
        bytes.extend(self.rows_hash);
        bytes.resize(Self::SIZE - 32, 0);
        let digest = domain_hash(b"SAC1/slide\0", &bytes);
        bytes.extend(digest.0);
        bytes
    }
    fn decode(bytes: &[u8]) -> Result<Self> {
        let invalid = || corrupt("in-place compaction journal");
        if bytes.len() != Self::SIZE || !bytes.starts_with(b"SAC1SLID") {
            return Err(invalid());
        }
        let slide = Self {
            id: bytes[8..24].try_into().unwrap(),
            at: u64_at(bytes, 24),
            old: wire::Preamble::decode(&bytes[32..160])?,
            new: wire::Preamble::decode(&bytes[160..288])?,
            root: spill::decode_ref(&bytes[288..332])?,
            generation: u64_at(bytes, 332),
            rows: u64_at(bytes, 340),
            end: u64_at(bytes, 348),
            original_end: u64_at(bytes, 356),
            batch: u64_at(bytes, 364),
            capacity: u64_at(bytes, 372),
            rows_hash: bytes[380..412].try_into().unwrap(),
        };
        let first = slide.old.first_record_offset();
        let bounded = slide.old.policy == wire::LocatorPolicy::Live
            && slide.new.policy == wire::LocatorPolicy::Live
            && slide.generation < u64::MAX
            && slide
                .end
                .checked_add(320)
                .is_some_and(|end| end <= slide.original_end)
            && after(slide.original_end)? <= slide.at
            && (1..=8 << 20).contains(&slide.batch)
            && slide.capacity <= 2 * (8 << 20) + 16384
            && slide.root.address.offset >= first
            && slide
                .root
                .address
                .offset
                .checked_add(u64::from(slide.root.address.length))
                .is_some_and(|end| end <= slide.end)
            && slide.rows <= (slide.end - first) / 64;
        if !bounded || slide.encode() != bytes {
            return Err(invalid());
        }
        Ok(slide)
    }
    pub(super) fn read(file: &File, at: u64) -> Result<Self> {
        let mut bytes = vec![0; Self::SIZE];
        read_at(file, &mut bytes, at)?;
        let slide = Self::decode(&bytes)?;
        if slide.at != at {
            return Err(corrupt("in-place compaction journal"));
        }
        Ok(slide)
    }
    /// Write everything that has to be durable before the note.
    pub(super) fn write(&self, file: &mut File, rows: &mut File) -> Result<()> {
        rows.seek(SeekFrom::Start(0))?;
        let mut at = self.rows_at();
        let mut bytes = vec![0; 64 << 10];
        loop {
            let count = rows.read(&mut bytes)?;
            if count == 0 {
                break;
            }
            write_at(file, &bytes[..count], at)?;
            at += count as u64;
        }
        if at != self.rows_at() + self.rows * ROW as u64 {
            return Err(corrupt("maintenance plan length"));
        }
        write_at(file, &self.encode(), self.at)
    }
    fn rows_at(&self) -> u64 {
        self.at + PAGE
    }
    fn redo_at(&self, turn: usize) -> u64 {
        // `decode` has bounded every term.
        let first = (self.rows_at() + self.rows * ROW as u64).next_multiple_of(PAGE);
        first + turn as u64 * (REDO_HEADER as u64 + self.capacity).next_multiple_of(PAGE)
    }
    /// The rows from this one on.
    pub(super) fn rows<'a>(&self, file: &'a File, from: u64) -> std::io::BufReader<Section<'a>> {
        std::io::BufReader::with_capacity(
            64 << 10,
            Section {
                file,
                at: self.rows_at() + from * ROW as u64,
                end: self.rows_at() + self.rows * ROW as u64,
            },
        )
    }
    pub(super) fn write_redo(&self, file: &mut File, turn: usize, redo: &Redo) -> Result<()> {
        redo.write(file, self.redo_at(turn), &self.id)
    }
    /// The newest redo record, and its turn.
    pub(super) fn newest_redo(&self, file: &File) -> Result<Option<(usize, Redo)>> {
        let mut newest: Option<(usize, Redo)> = None;
        for turn in 0..2 {
            let redo = Redo::read(file, self.redo_at(turn), &self.id, self.capacity)?;
            if let Some(redo) = redo
                && newest
                    .as_ref()
                    .is_none_or(|(_, other)| redo.next > other.next)
            {
                newest = Some((turn, redo));
            }
        }
        Ok(newest)
    }
}
pub(super) struct Section<'a> {
    file: &'a File,
    at: u64,
    end: u64,
}
impl Read for Section<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        use std::os::unix::fs::FileExt;
        let length = (self.end - self.at).min(bytes.len() as u64) as usize;
        let count = self.file.read_at(&mut bytes[..length], self.at)?;
        self.at += count as u64;
        Ok(count)
    }
}

/// Bytes that are about to be written to `begin`. If the record is durable, the
/// write can be repeated.
pub(super) struct Redo {
    /// Rows of the slide that are done with this write.
    pub next: u64,
    pub begin: u64,
    /// After space for the header, so that the record is one write.
    bytes: Vec<u8>,
}
impl Redo {
    pub(super) fn with_capacity(payload: usize) -> Self {
        let mut bytes = Vec::with_capacity(REDO_HEADER + payload);
        bytes.resize(REDO_HEADER, 0);
        Self {
            next: 0,
            begin: 0,
            bytes,
        }
    }
    pub(super) fn clear(&mut self) {
        self.bytes.truncate(REDO_HEADER);
    }
    pub(super) fn push(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }
    pub(super) fn payload(&self) -> &[u8] {
        &self.bytes[REDO_HEADER..]
    }
    fn header(&self, id: &[u8; 16]) -> [u8; REDO_HEADER] {
        let mut header = [0; REDO_HEADER];
        header[..8].copy_from_slice(b"SAC1REDO");
        header[8..24].copy_from_slice(id);
        header[24..32].copy_from_slice(&self.next.to_le_bytes());
        header[32..40].copy_from_slice(&self.begin.to_le_bytes());
        header[40..48].copy_from_slice(&(self.payload().len() as u64).to_le_bytes());
        let mut hash = blake3::Hasher::new();
        hash.update(b"SAC1/redo\0")
            .update(&header[..48])
            .update(self.payload());
        header[48..80].copy_from_slice(hash.finalize().as_bytes());
        header
    }
    pub(super) fn write(&self, file: &mut File, at: u64, id: &[u8; 16]) -> Result<()> {
        write_at(file, &self.header(id), at)?;
        write_at(file, self.payload(), at + REDO_HEADER as u64)
    }
    /// The record at this place, if there is a complete one of this change.
    pub(super) fn read(file: &File, at: u64, id: &[u8; 16], capacity: u64) -> Result<Option<Self>> {
        let available = file.metadata()?.len().saturating_sub(at);
        if available < REDO_HEADER as u64 {
            return Ok(None);
        }
        let mut header = [0; REDO_HEADER];
        read_at(file, &mut header, at)?;
        let length = u64_at(&header, 40);
        if &header[..8] != b"SAC1REDO"
            || header[8..24] != id[..]
            || length > capacity.min(available - REDO_HEADER as u64)
        {
            return Ok(None);
        }
        let mut redo = Self {
            next: u64_at(&header, 24),
            begin: u64_at(&header, 32),
            bytes: vec![0; REDO_HEADER + length as usize],
        };
        read_at(
            file,
            &mut redo.bytes[REDO_HEADER..],
            at + REDO_HEADER as u64,
        )?;
        Ok((redo.header(id) == header).then_some(redo))
    }
}
/// A crash can leave a journal whose note was never written, so nothing has
/// changed. `end` is the end of the publication. Returns whether it cut one off.
pub(super) fn discard_unused(file: &mut File, end: u64) -> Result<bool> {
    let at = after(end)?;
    let length = file.metadata()?.len();
    if length < at.saturating_add(PAGE) {
        return Ok(false);
    }
    if !Slide::read(file, at).is_ok_and(|slide| slide.original_end == end) {
        return Ok(false);
    }
    file.set_len(end)?;
    durable(file)?;
    Ok(true)
}
