//! Entry points for the registry targets in `fuzz/fuzz_targets`.
use crate::{
    Artifact, Error, Result,
    archive::sections,
    layout::{Blob, BlobSource, Chunk, FORMAT, Layout, Plan, split},
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

#[derive(Default)]
struct Memory(HashMap<String, Vec<u8>>);

impl BlobSource for Memory {
    fn chunk(&self, blob: &Blob) -> Result<Vec<u8>> {
        self.0.get(&blob.sha256).cloned().ok_or(Error::Missing(1))
    }
    fn links(&self, blob: &Blob) -> Result<Arc<Vec<u8>>> {
        self.chunk(blob).map(Arc::new)
    }
}

fn artifact(sha256: String, bytes: u64) -> Artifact {
    Artifact {
        sha256,
        bytes,
        snapshot_id: "0".repeat(64),
        commit_id: "0".repeat(64),
        profiles: vec![],
        annotations: Default::default(),
    }
}

fn restore(plan: &Plan, memory: &Memory) -> Result<Vec<u8>> {
    let mut archive = Vec::new();
    for (section, start) in sections(plan) {
        assert_eq!(start, archive.len() as u64);
        archive.extend(plan.restore(section, memory)?);
    }
    assert_eq!(archive.len() as u64, plan.len());
    Ok(archive)
}

/// Every archive that splits must be restored exactly.
pub fn split_archive(data: &[u8]) {
    let blobs = Mutex::new(HashMap::new());
    let Ok(parts) = split(data, data.len() as u64, |_, blob, bytes| {
        let mut blobs = blobs.lock().expect("no thread panics");
        blobs.insert(blob.sha256.clone(), bytes.to_vec());
        Ok(())
    }) else {
        return;
    };
    let memory = Memory(blobs.into_inner().expect("no thread panics"));
    let artifact = artifact(parts.sha256.clone(), parts.bytes);
    let plan = Plan::new(parts.into_layout(artifact), u64::MAX).expect("a valid layout");
    assert!(restore(&plan, &memory).expect("restorable blobs") == data);
}

/// Hostile chunks and links with consistent digests must fail cleanly.
pub fn restore_layout(data: &[u8]) {
    let Some((counts, mut rest)) = data.split_at_checked(16) else {
        return;
    };
    let mut memory = Memory::default();
    let mut take = |length: usize| {
        let (head, tail) = rest.split_at(length.min(rest.len()));
        rest = tail;
        let blob = Blob {
            sha256: crate::sha256(head),
            bytes: head.len() as u64,
        };
        memory.0.insert(blob.sha256.clone(), head.to_vec());
        blob
    };
    let mut chunks = Vec::new();
    let mut entries = 0;
    for pair in counts.as_chunks::<2>().0.iter().take(6) {
        let blob = take(8 * (usize::from(pair[0]) + 1));
        let links = u64::from(pair[1] % 16);
        entries += links;
        chunks.push(Chunk {
            sha256: blob.sha256,
            bytes: blob.bytes,
            links,
        });
    }
    let links = take(12 * entries as usize);
    let bytes = 128 + 160 + chunks.iter().map(|chunk| chunk.bytes).sum::<u64>();
    let layout = Layout {
        format: FORMAT.into(),
        artifact: artifact("0".repeat(64), bytes),
        chunks,
        links: if links.bytes == 0 {
            vec![]
        } else {
            vec![links]
        },
        trailer: "0".repeat(320),
    };
    if let Ok(plan) = Plan::new(layout, u64::MAX) {
        let _ = restore(&plan, &memory);
    }
}

/// Records from disk and from the network.
pub fn parse_records(data: &[u8]) {
    let _ = serde_json::from_slice::<Layout>(data).map(|layout| Plan::new(layout, u64::MAX));
    let _ = serde_json::from_slice::<crate::Release>(data).map(|release| release.validate());
    let _ = serde_json::from_slice::<crate::Page>(data);
}

/// Text that people type, and headers that servers and clients send.
pub fn parse_protocol(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(reference) = text.parse::<crate::Reference>() {
        assert_eq!(reference.to_string(), text);
    }
    if let Ok(scope) = text.parse::<crate::trust::Scope>() {
        assert_eq!(scope.to_string(), text);
    }
    if let Ok(key) = text.parse::<crate::trust::PublicKey>() {
        assert_eq!(key.to_string(), text);
    }
    let _ = text.parse::<crate::Locator>();
    crate::server::fuzz_headers(text);
    crate::oci::fuzz_headers(text);
}

/// A policy and a release that both come from somewhere else. A signature that
/// nobody made must never be accepted.
pub fn check_trust(data: &[u8]) {
    let split = data.iter().position(|byte| *byte == 0).unwrap_or(0);
    let (policy, release) = data.split_at(split);
    let release = release.strip_prefix(&[0]).unwrap_or(release);
    let Ok(release) = serde_json::from_slice::<crate::Release>(release) else {
        return;
    };
    let signers = release.signers();
    assert!(signers.is_err() || release.signatures.is_empty());
    if let Ok(policy) = serde_json::from_slice::<crate::trust::Policy>(policy) {
        assert!(!matches!(policy.check(&release), Ok(Some(_))));
    }
}
