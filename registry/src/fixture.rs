// Shared by unit tests and, through `tests/common`, by integration tests.
use sac::{
    MemoryStore, ObjectRef, ObjectStore,
    cbor::{Value, encode},
    resources::{ArchiveBuilder, Limits, Profile, path_from_str, snapshot},
    v1::metadata::MetadataEditor,
};

pub const PROFILE: &str = "example.investigation";

/// Deterministic bytes that do not compress.
pub fn noise(seed: u64, length: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    std::iter::repeat_with(|| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 32) as u8
    })
    .take(length)
    .collect()
}

pub struct Archive<'a> {
    /// Small objects under the profile root, with references between them.
    pub nodes: u64,
    /// Changes the length and content of one object near the middle.
    pub edit: u64,
    pub title: &'a str,
    pub tags: &'a [&'a str],
    pub compression: i32,
}

impl Default for Archive<'_> {
    fn default() -> Self {
        Self {
            nodes: 0,
            edit: 0,
            title: "Sample",
            tags: &["arm64"],
            compression: 0,
        }
    }
}

impl Archive<'_> {
    /// A sealed archive with one 512 KiB resource and a profile root.
    pub fn build(&self) -> Vec<u8> {
        let mut store = MemoryStore::sealed();
        store.set_compression_level(self.compression);
        let mut builder = ArchiveBuilder::new(&mut store);
        builder
            .add_file(
                &path_from_str("payload.bin").unwrap(),
                &vec![139; 512 << 10],
            )
            .unwrap();
        let directory = builder.finish_directory().unwrap();
        let object = |store: &mut MemoryStore, role: &str, data, children: &[ObjectRef]| {
            let value = encode(&Value::Array(vec![
                Value::Text(PROFILE.into()),
                Value::Text(role.into()),
                Value::Uint(1),
                Value::Bytes(data),
            ]));
            store.put(8, 1, &value, children).unwrap()
        };
        let mut leaves: Vec<ObjectRef> = Vec::new();
        let mut children = vec![directory];
        for index in 0..self.nodes {
            let length = 64 + (index as usize * 37) % 1500;
            let data = if self.edit > 0 && index == self.nodes / 2 {
                noise(self.edit << 32, length + 40 * self.edit as usize)
            } else {
                noise(index, length)
            };
            leaves.push(object(&mut store, "leaf", data, &[]));
            if index % 50 == 49 {
                // Refer to near and to far objects.
                let mut group = leaves[leaves.len() - 50..].to_vec();
                group.push(leaves[leaves.len() / 3]);
                group.push(leaves[leaves.len() / 7]);
                group.sort_by_key(|child| child.address.offset);
                group.dedup();
                children.push(object(
                    &mut store,
                    "group",
                    index.to_le_bytes().into(),
                    &group,
                ));
            }
        }
        let root = object(&mut store, "root", vec![0], &children);
        let profile = Profile {
            id: PROFILE.into(),
            version: 1,
            root,
        };
        let snapshot = snapshot(&mut store, directory, vec![profile], vec![]).unwrap();
        let mut metadata = MetadataEditor::open(&mut store, snapshot, Limits::default()).unwrap();
        metadata
            .set("sac.registry.title", &Value::Text(self.title.into()))
            .unwrap();
        let tags = self.tags.iter().map(|tag| Value::Text((*tag).into()));
        metadata
            .set("sac.registry.tags", &Value::Array(tags.collect()))
            .unwrap();
        let snapshot = metadata.finish().unwrap();
        store.publish(snapshot).unwrap();
        store.as_bytes().to_vec()
    }
}
