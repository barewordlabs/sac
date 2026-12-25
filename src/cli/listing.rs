//! The listing of an archive, for `sac list` and `sac registry files`.
use super::{
    LimitedWriter,
    terminal::{Format, bytes, counted, plain},
};
use crate::v1::{
    ObjectStore, Result, cbor,
    resources::{ArchiveReader, EntryKind, ResourceEntry},
};
use serde::{Serialize, Serializer, ser::SerializeStruct as _};
use std::{
    fmt,
    io::{self, Write},
};

/// Write one line for each entry, up to `limit` bytes in all.
pub fn list<S: ObjectStore + ?Sized>(
    reader: &ArchiveReader<'_, S>,
    format: Format,
    limit: u64,
) -> Result<()> {
    let mut out = LimitedWriter {
        inner: io::BufWriter::new(io::stdout().lock()),
        written: 0,
        limit,
    };
    let (mut files, mut total) = (0, 0);
    reader.visit_entries(&mut |entry| {
        if format.is_text() {
            files += u64::from(entry.kind == EntryKind::File);
            total += entry.length;
            writeln!(out, "{}", entry_text(&entry))?;
        } else {
            serde_json::to_writer(&mut out, &Row(&entry)).map_err(io::Error::from)?;
            out.write_all(b"\n")?;
        }
        Ok(())
    })?;
    if format.is_text() {
        writeln!(out, "{}, {}", counted(files, "file"), bytes(total))?;
    }
    out.flush()?;
    Ok(())
}

/// One line of a listing for a person.
fn entry_text(entry: &ResourceEntry) -> String {
    let lossy = |bytes: &[u8]| plain(&String::from_utf8_lossy(bytes));
    let path = lossy(&entry.path.join(&b'/'));
    match entry.kind {
        EntryKind::File => format!("{:>10}  {path}", bytes(entry.length)),
        EntryKind::Directory => format!("{:>10}  {path}/", ""),
        EntryKind::Symlink => {
            let target = entry.link_target.as_deref().unwrap_or_default();
            format!("{:>10}  {path} -> {}", "link", lossy(target))
        }
    }
}

/// One `sac.resource.v1` record. Archives can have millions of entries, so it
/// is written without building a document first.
struct Row<'a>(&'a ResourceEntry);

impl Serialize for Row<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let entry = self.0;
        let kind = match entry.kind {
            EntryKind::File => "file",
            EntryKind::Directory => "directory",
            EntryKind::Symlink => "symlink",
        };
        let mut row = serializer.serialize_struct("Row", 7)?;
        row.serialize_field("schema", "sac.resource.v1")?;
        row.serialize_field("path", &Text(&entry.path))?;
        row.serialize_field("path_hex", &HexList(&entry.path))?;
        row.serialize_field("kind", kind)?;
        row.serialize_field("length", &Shown(entry.length))?;
        if matches!(&entry.metadata, cbor::Value::Map(rows) if rows.is_empty()) {
            row.serialize_field("metadata_cbor_hex", "a0")?;
        } else {
            row.serialize_field("metadata_cbor_hex", &Hex(&cbor::encode(&entry.metadata)))?;
        }
        row.serialize_field("link_target_hex", &entry.link_target.as_deref().map(Hex))?;
        row.end()
    }
}

/// A path as text, or null if a part of it is not UTF-8.
struct Text<'a>(&'a [Vec<u8>]);
/// Bytes in lowercase hexadecimal.
struct Hex<'a>(&'a [u8]);
struct HexList<'a>(&'a [Vec<u8>]);
/// A number as a decimal string, which every JSON reader keeps exactly.
struct Shown(u64);

impl Serialize for Text<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        if self.0.iter().any(|part| std::str::from_utf8(part).is_err()) {
            return serializer.serialize_none();
        }
        if let [part] = self.0 {
            return serializer.serialize_str(std::str::from_utf8(part).unwrap_or_default());
        }
        serializer.collect_str(self)
    }
}
impl fmt::Display for Text<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, part) in self.0.iter().enumerate() {
            if index > 0 {
                formatter.write_str("/")?;
            }
            formatter.write_str(std::str::from_utf8(part).map_err(|_| fmt::Error)?)?;
        }
        Ok(())
    }
}
impl fmt::Display for Hex<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        for part in self.0.chunks(32) {
            let mut text = [0; 64];
            for (pair, byte) in text.as_chunks_mut::<2>().0.iter_mut().zip(part) {
                pair[0] = DIGITS[usize::from(byte >> 4)];
                pair[1] = DIGITS[usize::from(byte & 15)];
            }
            let text = std::str::from_utf8(&text[..2 * part.len()]).map_err(|_| fmt::Error)?;
            formatter.write_str(text)?;
        }
        Ok(())
    }
}
impl Serialize for Hex<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}
impl Serialize for HexList<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(|part| Hex(part)))
    }
}
impl Serialize for Shown {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The record as a document, which is easier to read and to get right.
    fn document(entry: &ResourceEntry) -> String {
        let name: Option<Vec<&str>> = entry
            .path
            .iter()
            .map(|part| std::str::from_utf8(part).ok())
            .collect();
        json!({
            "schema": "sac.resource.v1",
            "path": name.map(|parts| parts.join("/")),
            "path_hex": entry.path.iter().map(hex::encode).collect::<Vec<_>>(),
            "kind": match entry.kind {
                EntryKind::File => "file",
                EntryKind::Directory => "directory",
                EntryKind::Symlink => "symlink",
            },
            "length": entry.length.to_string(),
            "metadata_cbor_hex": hex::encode(cbor::encode(&entry.metadata)),
            "link_target_hex": entry.link_target.as_ref().map(hex::encode),
        })
        .to_string()
    }

    #[test]
    fn records_equal_their_documents() {
        let long: Vec<u8> = (0..=255).chain(0..=255).collect();
        let paths: [&[&[u8]]; 7] = [
            &[],
            &[b"a"],
            &[b"a", b"b c", "\u{e9}\"\\\n\u{1}\u{2028}".as_bytes()],
            &[b"", b""],
            &[b"ok", b"\xff\xfe"],
            &[&long],
            &[b"\x7f\t", &[b'x'; 300]],
        ];
        let metadata = [
            cbor::Value::Map(vec![]),
            cbor::decode(b"\xa1\x64mode\x19\x01\xa4").unwrap(),
            cbor::Value::Array(vec![]),
        ];
        for path in paths {
            for metadata in &metadata {
                for (kind, link_target) in [
                    (EntryKind::File, None),
                    (EntryKind::Directory, None),
                    (EntryKind::Symlink, Some(long.clone())),
                    (EntryKind::Symlink, Some(vec![])),
                ] {
                    let entry = ResourceEntry {
                        path: path.iter().map(|part| part.to_vec()).collect(),
                        kind,
                        length: u64::MAX,
                        metadata: metadata.clone(),
                        link_target,
                    };
                    let row = serde_json::to_string(&Row(&entry)).unwrap();
                    assert_eq!(row, document(&entry));
                }
            }
        }
    }
}
