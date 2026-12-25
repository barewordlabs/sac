//! Conversion of registries that used one file per SAC frame.
use crate::{
    Artifact, Error, MAX_RECORD_BYTES, Reference, Registry, Release, Result, check_digest,
    durable::{barrier, flush_directory},
    layout::Blob,
    store::{Author, StoreFormat, read_format, read_json},
    transfer::copy_bounded,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{self, Write},
    path::Path,
};

const MAX_OLD_LAYOUT_BYTES: u64 = 32 << 20;

#[derive(Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum OldPart {
    Inline {
        hex: String,
    },
    Blob {
        object: String,
        sha256: String,
        bytes: u64,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OldLayout {
    format: String,
    artifact: Artifact,
    parts: Vec<OldPart>,
}

/// The result of `upgrade`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct Upgrade {
    /// False when the registry already used the current format.
    pub upgraded: bool,
    /// Releases that were converted.
    pub releases: u64,
}

/// Write every release of a version 1 registry in the current format, then
/// remove the old files. An interrupted upgrade can run again.
pub fn upgrade(path: impl AsRef<Path>, maximum: u64) -> Result<Upgrade> {
    let root = fs::canonicalize(&path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            Error::NoRegistry(path.as_ref().display().to_string())
        } else {
            error.into()
        }
    })?;
    let registry = Registry::at(root.clone(), maximum, true)?;
    let guard = std::sync::Arc::new(registry.exclude()?);
    match read_format(&root)? {
        StoreFormat::Current => return Ok(Upgrade::default()),
        StoreFormat::Empty | StoreFormat::Legacy => (),
    }
    registry.sweep(&guard, false)?;
    let mut old = Vec::new();
    for entry in fs::read_dir(root.join("releases"))? {
        let entry = entry?;
        let key = entry.file_name();
        if key.to_str().is_none_or(|key| check_digest(key).is_err()) {
            continue;
        }
        let release: Release = read_json(&entry.path(), MAX_RECORD_BYTES)?;
        let reference = release.validate()?;
        let mut staged = registry.stage(&guard)?;
        copy_archive(&registry, &release.artifact, &mut staged.file)?;
        let published = registry.publish_staged(
            &reference,
            release.profile.as_deref(),
            staged,
            None,
            Author::Keys(&[]),
        )?;
        if published != release {
            return Err(Error::Integrity("upgraded release differs"));
        }
        old.push((entry.path(), reference));
    }
    for (path, reference) in &old {
        confirm(&registry, reference)?;
        fs::remove_file(path)?;
    }
    flush_directory(&root.join("releases"))?;
    // Every remaining old layout and body belongs to no release.
    for entry in fs::read_dir(root.join("archives"))? {
        let path = entry?.path();
        if read_json::<OldLayout>(&path, MAX_OLD_LAYOUT_BYTES).is_ok() {
            fs::remove_file(path)?;
        }
    }
    for entry in fs::read_dir(root.join("objects"))? {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| check_digest(name).is_ok())
        {
            fs::remove_dir_all(entry.path())?;
        }
    }
    registry.write_format()?;
    flush_directory(&root)?;
    barrier(&root)?;
    Ok(Upgrade {
        upgraded: true,
        releases: old.len() as u64,
    })
}

fn confirm(registry: &Registry, reference: &Reference) -> Result<()> {
    let release = registry.resolve(reference)?;
    registry.plan(&release.artifact.sha256).map(|_| ())
}

fn copy_archive(registry: &Registry, artifact: &Artifact, output: &mut impl Write) -> Result<()> {
    let path = registry.archive_path(&artifact.sha256)?;
    let layout = match read_json::<OldLayout>(&path, MAX_OLD_LAYOUT_BYTES) {
        Ok(layout) => layout,
        // Another release with the same archive was upgraded before this one.
        Err(Error::Json(_)) => {
            let copied = copy_bounded(registry.archive(&artifact.sha256)?, output, artifact.bytes)?;
            if copied != artifact.bytes {
                return Err(Error::Integrity("version 1 archive length"));
            }
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    if layout.format != "sac.registry.layout/v1" || layout.artifact != *artifact {
        return Err(Error::Integrity("version 1 release binding"));
    }
    for part in layout.parts {
        match part {
            OldPart::Inline { hex } => output.write_all(
                &hex::decode(hex).map_err(|_| Error::Integrity("version 1 layout bytes"))?,
            )?,
            OldPart::Blob {
                object,
                sha256,
                bytes,
            } => {
                check_digest(&object)?;
                let blob = Blob { sha256, bytes };
                blob.validate()?;
                let path = registry
                    .directory("objects")
                    .join(object)
                    .join(&blob.sha256);
                let file = File::open(path)?;
                if file.metadata()?.len() != blob.bytes {
                    return Err(Error::Integrity("stored blob digest or length"));
                }
                let mut data = Vec::with_capacity(blob.bytes as usize);
                copy_bounded(file, &mut data, blob.bytes)?;
                blob.check(&data)?;
                output.write_all(&data)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::Archive;

    #[test]
    fn upgrade_rejects_oversized_corrupt_v1_blob_without_unbounded_read() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("legacy");
        for sub in ["releases", "archives", "objects", "staging"] {
            fs::create_dir_all(root.join(sub)).unwrap();
        }
        let sample = Archive::default().build();
        let fake_obj = "a".repeat(64);
        let fake_sha = "b".repeat(64);
        let blob_dir = root.join("objects").join(&fake_obj);
        fs::create_dir_all(&blob_dir).unwrap();
        // Blob declares 10 bytes, but file on disk is 100 KiB.
        fs::write(blob_dir.join(&fake_sha), vec![0x55; 100 * 1024]).unwrap();

        let artifact = Artifact {
            sha256: crate::sha256(&sample),
            bytes: sample.len() as u64,
            commit_id: "c".repeat(64),
            snapshot_id: "d".repeat(64),
            profiles: Vec::new(),
            annotations: std::collections::BTreeMap::new(),
        };
        let release = Release {
            reference: "team/pkg@1".into(),
            artifact: artifact.clone(),
            profile: None,
            signatures: Vec::new(),
        };
        let key = crate::sha256(b"team/pkg@1");
        fs::write(
            root.join("releases").join(&key),
            serde_json::to_vec(&release).unwrap(),
        )
        .unwrap();
        let old_layout = serde_json::json!({
            "format": "sac.registry.layout/v1",
            "artifact": artifact,
            "parts": [
                {"kind": "Blob", "object": fake_obj, "sha256": fake_sha, "bytes": 10}
            ]
        });
        fs::write(
            root.join("archives").join(&release.artifact.sha256),
            serde_json::to_vec(&old_layout).unwrap(),
        )
        .unwrap();

        let err = upgrade(&root, 1 << 30).unwrap_err();
        assert!(
            matches!(err, Error::Integrity(_)),
            "expected Integrity error on mismatched v1 blob length, got {err:?}"
        );
    }
}
