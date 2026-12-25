//! Archives with correct hashes and wrong contents.
//!
//! Whoever writes an archive also computes its hashes, so a hostile archive has
//! correct ones. Random bytes never get past them. This builds a complete graph
//! of core objects and damages it before it is hashed: a decision for every
//! object says whether, and how. The decisions come from the input, so a test
//! can draw them from a generator and a fuzzer can choose them by coverage. An
//! empty input makes the undamaged archive.
use sac::{
    ObjectHash, PositionalStore,
    resources::{ArchiveReader, EntryKind, Limits},
    v1::domain_hash,
};

/// A CBOR item that can be wrong in ways that an ordinary encoder refuses.
#[derive(Clone, Debug)]
enum Item {
    Null,
    Bool(bool),
    Uint(u64),
    /// `-1 - n`
    Negative(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Item>),
    /// Written in this order, also if that is wrong.
    Map(Vec<(Item, Item)>),
    /// Any encoding, also a malformed one.
    Raw(Vec<u8>),
}
use Item::{Array, Bytes, Map, Null, Text, Uint};

fn head(major: u8, n: u64, out: &mut Vec<u8>) {
    let major = major << 5;
    match n {
        0..24 => out.push(major | n as u8),
        24..=0xff => out.extend([major | 24, n as u8]),
        0x100..=0xffff => {
            out.push(major | 25);
            out.extend((n as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(major | 26);
            out.extend((n as u32).to_be_bytes());
        }
        _ => {
            out.push(major | 27);
            out.extend(n.to_be_bytes());
        }
    }
}
impl Item {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Null => out.push(0xf6),
            Item::Bool(value) => out.push(0xf4 + u8::from(*value)),
            Uint(n) => head(0, *n, out),
            Item::Negative(n) => head(1, *n, out),
            Bytes(bytes) => {
                head(2, bytes.len() as u64, out);
                out.extend(bytes);
            }
            Text(text) => {
                head(3, text.len() as u64, out);
                out.extend(text.as_bytes());
            }
            Array(items) => {
                head(4, items.len() as u64, out);
                items.iter().for_each(|item| item.encode(out));
            }
            Map(pairs) => {
                head(5, pairs.len() as u64, out);
                for (key, value) in pairs {
                    key.encode(out);
                    value.encode(out);
                }
            }
            Item::Raw(bytes) => out.extend(bytes),
        }
    }
    fn count(&self) -> usize {
        1 + match self {
            Array(items) => items.iter().map(Self::count).sum(),
            Map(pairs) => pairs.iter().map(|(k, v)| k.count() + v.count()).sum(),
            _ => 0,
        }
    }
    /// The item with this number in depth-first order.
    fn nth(&mut self, n: &mut usize) -> Option<&mut Self> {
        if *n == 0 {
            return Some(self);
        }
        *n -= 1;
        match self {
            Array(items) => items.iter_mut().find_map(|item| item.nth(n)),
            Map(pairs) => pairs.iter_mut().find_map(|(key, value)| {
                // Two loans of `n`, one after the other.
                if let Some(found) = key.nth(n) {
                    return Some(found);
                }
                value.nth(n)
            }),
            _ => None,
        }
    }
}

/// Decisions from the input. After its end every decision is the first choice.
struct Choices<'a>(&'a [u8]);
impl Choices<'_> {
    fn below(&mut self, limit: usize) -> usize {
        match self.0.split_first() {
            Some((byte, rest)) => {
                self.0 = rest;
                usize::from(*byte) % limit
            }
            None => 0,
        }
    }
    fn pick<T: Clone>(&mut self, options: &[T]) -> T {
        options[self.below(options.len())].clone()
    }
    fn number(&mut self) -> u64 {
        self.pick(&[
            0,
            1,
            2,
            3,
            16,
            17,
            24,
            255,
            256,
            1024,
            49_152,
            49_153,
            65_536,
            1 << 31,
            u64::from(u32::MAX),
            1 << 32,
            i64::MAX as u64,
            1 << 63,
            u64::MAX,
        ])
    }
    fn item(&mut self) -> Item {
        match self.below(12) {
            0 => Null,
            1 => Item::Bool(true),
            2 | 3 => Uint(self.number()),
            4 => Item::Negative(self.number()),
            5 | 6 => Bytes(self.pick(&[
                b"".to_vec(),
                b".".to_vec(),
                b"..".to_vec(),
                b"a/b".to_vec(),
                b"a\0".to_vec(),
                b"\xff\xfe".to_vec(),
                b"zz".to_vec(),
                vec![b'x'; 4096],
                vec![b'x'; 4097],
            ])),
            7 => Text(
                self.pick(&["", "a", "org.a.b", "Org.a", "sac.metadata.v1", "\u{e9}.b"])
                    .into(),
            ),
            8 => Array(Vec::new()),
            9 => Map(Vec::new()),
            10 => Map(vec![(Text("mode".into()), Uint(self.number()))]),
            // Floats, tags, indefinite and cut lengths, long forms, bad UTF-8.
            _ => Item::Raw(self.pick(&[
                b"\xf9\x00\x00".to_vec(),
                b"\xc0\x00".to_vec(),
                b"\x9f\xff".to_vec(),
                b"\x18\x01".to_vec(),
                b"\x59\xff\xff".to_vec(),
                b"\x9b\xff\xff\xff\xff\xff\xff\xff\xff".to_vec(),
                b"\x61\xff".to_vec(),
                b"\xf7".to_vec(),
                b"".to_vec(),
                b"\x00\x00".to_vec(),
                [vec![0x81; 70], vec![0]].concat(),
            ])),
        }
    }
    fn damage(&mut self, body: &mut Item) {
        let mut n = self.below(body.count());
        let Some(item) = body.nth(&mut n) else {
            return;
        };
        match (self.below(8), item) {
            (0..4, Uint(n)) => {
                *n = match self.below(3) {
                    0 => n.wrapping_add(1),
                    1 => n.saturating_sub(1),
                    _ => self.number(),
                }
            }
            (0..3, Bytes(bytes)) => match self.below(3) {
                0 => bytes.push(b'z'),
                1 => drop(bytes.pop()),
                _ => bytes.insert(0, 0),
            },
            (0..3, Text(text)) => match self.below(3) {
                0 => text.push('x'),
                1 => drop(text.pop()),
                _ => *text = text.to_uppercase(),
            },
            (0..6, Array(items)) if !items.is_empty() => {
                let at = self.below(items.len());
                let other = self.below(items.len());
                match self.below(4) {
                    0 => drop(items.remove(at)),
                    1 => items.insert(at, items[at].clone()),
                    2 => items.swap(at, other),
                    _ => items.push(self.item()),
                }
            }
            (0..6, Map(pairs)) if !pairs.is_empty() => {
                let at = self.below(pairs.len());
                match self.below(3) {
                    0 => drop(pairs.remove(at)),
                    1 => pairs.insert(at, pairs[at].clone()),
                    _ => pairs.reverse(),
                }
            }
            (_, item) => *item = self.item(),
        }
    }
}

#[derive(Clone, Copy)]
struct Frame {
    offset: u64,
    span: u32,
    id: [u8; 32],
}
struct Writer<'a> {
    choices: Choices<'a>,
    bytes: Vec<u8>,
    frames: Vec<Frame>,
    damaged: bool,
}
fn hash(domain: &str, bytes: &[u8]) -> [u8; 32] {
    domain_hash(format!("{domain}\0").as_bytes(), bytes).0
}
fn crc32c(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(u32::MAX, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
            (crc >> 1) ^ (0x82f6_3b78 & (crc & 1).wrapping_neg())
        })
    })
}
impl Writer<'_> {
    fn put(&mut self, mut kind: u16, body: &Item, children: &[Frame]) -> Frame {
        let mut children = children.to_vec();
        let mut body = body.clone();
        let mut schema = 1u16;
        // One of eight objects is damaged, and some of these more than once.
        if self.choices.below(8) == 7 {
            self.damaged = true;
            for _ in 0..=self.choices.below(3) {
                match self.choices.below(16) {
                    0 if !children.is_empty() => drop(children.pop()),
                    1 if !children.is_empty() => children.push(children[0]),
                    2 => children.reverse(),
                    3 if !self.frames.is_empty() => {
                        let other = self.choices.below(self.frames.len());
                        children.push(self.frames[other]);
                    }
                    4 => schema = self.choices.pick(&[0, 2, u16::MAX]),
                    5 => {
                        kind = self
                            .choices
                            .pick(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 42_000])
                    }
                    // The right identity at the wrong place.
                    6 if !children.is_empty() && !self.frames.is_empty() => {
                        let other = self.choices.below(self.frames.len());
                        children[0].offset = self.frames[other].offset;
                        children[0].span = self.frames[other].span;
                    }
                    _ => self.choices.damage(&mut body),
                }
            }
        }
        let mut canonical = Vec::new();
        canonical.extend(kind.to_le_bytes());
        canonical.extend(schema.to_le_bytes());
        canonical.extend((children.len() as u32).to_le_bytes());
        children.iter().for_each(|child| canonical.extend(child.id));
        match &body {
            // Kind 7 is bytes and not CBOR.
            Bytes(bytes) if kind == 7 => canonical.extend(bytes),
            body => body.encode(&mut canonical),
        }
        let id = hash("SAC1/object", &canonical);
        let mut frame = b"SO1\0\0\x01".to_vec();
        frame.extend((children.len() as u16).to_le_bytes());
        frame.extend((canonical.len() as u32).to_le_bytes());
        frame.extend((canonical.len() as u32).to_le_bytes());
        frame.extend(id);
        frame.extend([0; 8]);
        let check = crc32c(&frame);
        frame[48..52].copy_from_slice(&check.to_le_bytes());
        frame.extend(canonical);
        for child in &children {
            frame.extend(child.offset.to_le_bytes());
            frame.extend(child.span.to_le_bytes());
        }
        frame.resize(frame.len().next_multiple_of(8), 0);
        let frame_place = Frame {
            offset: self.bytes.len() as u64,
            span: frame.len() as u32,
            id,
        };
        self.bytes.extend(frame);
        self.frames.push(frame_place);
        frame_place
    }
}

fn text(value: &str) -> Item {
    Text(value.into())
}
fn file(name: &str, metadata: Vec<(Item, Item)>, length: u64, storage: u64, data: Item) -> Item {
    Array(vec![
        Bytes(name.into()),
        Uint(0),
        Map(metadata),
        Array(vec![Uint(length), Uint(storage), data]),
    ])
}

/// A sealed or live archive, and whether something in it was damaged.
pub fn build(input: &[u8]) -> (Vec<u8>, bool) {
    let mut choices = Choices(input);
    let live = choices.below(4) == 3;
    let mut preamble = b"SAC1\0\0\0\0".to_vec();
    preamble.extend([u8::from(live), 0, 0, 0, 0, 0, 0, 0]);
    preamble.extend([if live { b'I' } else { 0 }; 16]);
    preamble.resize(96, 0);
    preamble.extend(hash("SAC1/preamble", &preamble));
    let digest = preamble[96..].to_vec();
    if live {
        preamble.resize(12_288, 0);
    }
    let mut writer = Writer {
        choices,
        bytes: preamble,
        frames: Vec::new(),
        damaged: false,
    };
    let w = &mut writer;
    let one = w.put(7, &Bytes(vec![b'A'; 100]), &[]);
    let two = w.put(7, &Bytes(vec![b'B'; 50]), &[]);
    let row = |length, child| Array(vec![Uint(length), child]);
    let first = w.put(5, &Array(vec![row(100, Uint(0)), row(30, Null)]), &[one]);
    let second = w.put(5, &Array(vec![row(50, Uint(0))]), &[two]);
    let extents = Array(vec![
        Uint(1),
        Array(vec![row(130, Uint(0)), row(180, Uint(1))]),
    ]);
    let extents = w.put(6, &extents, &[first, second]);
    let attributes = vec![
        (text("mode"), Uint(0o644)),
        (text("mtime"), Array(vec![Uint(5), Uint(6)])),
    ];
    let left = Array(vec![
        file("a", attributes, 5, 0, Bytes(b"hello".into())),
        file("b", vec![], 180, 1, Uint(0)),
    ]);
    let left = w.put(3, &left, &[extents]);
    let link = [
        Bytes(b"c".into()),
        Uint(2),
        Map(vec![]),
        Bytes(b"../t".into()),
    ];
    let media = vec![(text("media_type"), text("text/plain"))];
    let right = Array(vec![
        Array(link.into()),
        file("d", media, 0, 0, Bytes(vec![])),
    ]);
    let right = w.put(3, &right, &[]);
    let fence = |name: &str, child| Array(vec![Bytes(name.into()), Uint(child)]);
    let branch = Array(vec![Uint(1), Array(vec![fence("b", 0), fence("d", 1)])]);
    let branch = w.put(4, &branch, &[left, right]);
    let own = vec![(text("org.a.b"), Array(vec![Uint(1), Null]))];
    let root = Array(vec![
        Array(vec![Bytes(b"dir".into()), Uint(1), Map(vec![]), Uint(0)]),
        file("f", own, 3, 0, Bytes(b"xyz".into())),
    ]);
    let root = w.put(3, &root, &[branch]);
    let profile = [
        text("org.a.b"),
        text("root"),
        Uint(1),
        Bytes(b"\x81\x00".into()),
    ];
    let profile = w.put(8, &Array(profile.into()), &[one]);
    let feature =
        |scope, id: &str, required| Array(vec![scope, text(id), Uint(1), Item::Bool(required)]);
    let snapshot = Array(vec![
        Uint(0),
        Array(vec![Array(vec![text("org.a.b"), Uint(1), Uint(1)])]),
        Array(vec![
            feature(text("org.a.b"), "org.z.q", true),
            feature(Null, "org.x.y", false),
        ]),
    ]);
    let snapshot = w.put(2, &snapshot, &[root, profile]);
    let catalogue = w.put(9, &Array(vec![Bytes(vec![1, 2]), Bytes(vec![])]), &[]);
    let commit = Array(vec![Uint(0), Uint(1), Null]);
    let commit = w.put(1, &commit, &[snapshot, catalogue]);

    let Writer {
        mut bytes, damaged, ..
    } = writer;
    let offset = bytes.len() as u64;
    let mut trailer = b"SAC1END\0".to_vec();
    trailer.extend(&digest);
    for field in [1, offset + 160, commit.offset, u64::from(commit.span)] {
        trailer.extend(field.to_le_bytes());
    }
    trailer.extend(commit.id);
    trailer.resize(128, 0);
    trailer.extend(hash("SAC1/trailer", &trailer));
    if live {
        let mut slot = b"SAC1SLOT".to_vec();
        slot.extend(&digest);
        slot.extend(1u64.to_le_bytes());
        slot.extend(offset.to_le_bytes());
        slot.extend(&trailer[128..]);
        slot.resize(4064, 0);
        slot.extend(hash("SAC1/slot", &slot));
        bytes[8192..12_288].copy_from_slice(&slot);
    }
    bytes.extend(trailer);
    (bytes, damaged)
}

/// Read a graph in every way. Nothing may panic, and what passes verification
/// must hold together: each listed entry is found by its path, and each file has
/// the length that it declares. Returns whether it passed.
pub fn check(input: &[u8]) -> bool {
    let (bytes, damaged) = build(input);
    let accepted = read(&bytes);
    assert!(damaged || accepted, "the undamaged archive is valid");
    accepted
}
fn read(bytes: &[u8]) -> bool {
    let Ok(store) = PositionalStore::open(bytes) else {
        return false;
    };
    let (Some(snapshot), Some(publication)) =
        (store.reader().snapshot(), store.reader().publication)
    else {
        return false;
    };
    let limits = Limits {
        max_entries: 4096,
        max_frames: 4096,
        max_edges: 16_384,
        max_logical_bytes: 1 << 20,
        max_file_bytes: 1 << 20,
        ..Limits::default()
    };
    let physical = store.validate_physical_with_limits(&limits);
    let Ok(archive) = ArchiveReader::open(&store, snapshot, limits) else {
        return false;
    };
    let verified = archive.verify_commit(publication.root);
    let listed = archive.list();
    if verified.is_ok() {
        assert!(listed.is_ok(), "a verified archive has a listing");
    }
    for entry in listed.into_iter().flatten() {
        let found = archive.lookup_shared(&entry.path);
        let mut content = Vec::new();
        let read = match entry.kind {
            EntryKind::File => archive.read_to(&entry.path, &mut content),
            _ => Ok(()),
        };
        if verified.is_ok() {
            let found = found.expect("a route").expect("an entry");
            assert_eq!(found.kind(), entry.kind);
            read.expect("a readable file");
            if entry.kind == EntryKind::File {
                assert_eq!(content.len() as u64, entry.length);
            }
        }
    }
    #[cfg(all(feature = "native", any(unix, windows)))]
    if let Ok(survey) = archive.survey_damage() {
        assert!(verified.is_err() || survey.is_intact());
    }
    let id = ObjectHash(snapshot.hash.0);
    physical.is_ok() && verified.is_ok_and(|report| report.snapshot_id == id.0)
}
