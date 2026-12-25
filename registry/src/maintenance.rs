//! Collection of unused storage and verification of everything stored.
use crate::{
    Error, MAX_LAYOUT_BYTES, Registry, Result, check_digest,
    layout::{Blob, Layout, Plan},
    store::read_json,
    transfer::parallel,
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs, io,
    path::PathBuf,
    sync::Mutex,
    time::{Duration, SystemTime},
};

/// What `Registry::collect` removed, or would remove in a dry run.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct Collection {
    /// Whether this only counts what a collection would remove.
    pub dry_run: bool,
    /// Layouts of archives that no release names.
    pub archives: u64,
    /// Blobs that no archive needs.
    pub blobs: u64,
    /// Staging files that interrupted writers left behind.
    pub abandoned_files: u64,
    /// Size of everything counted above.
    pub bytes: u64,
}

/// One entry that `Registry::verify` could not confirm.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct Problem {
    /// `release`, `signature`, `publisher`, `archive` or `blob`.
    pub kind: &'static str,
    /// The release, archive or blob that is affected.
    pub id: String,
    /// What is wrong.
    pub detail: String,
    /// Live releases that this problem affects.
    pub releases: Vec<String>,
}

/// What [`Registry::verify`](crate::Registry::verify) found.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct Verification {
    /// Releases that were checked.
    pub releases: u64,
    /// Those that carry at least one valid signature.
    pub signed_releases: u64,
    /// Names that stay reserved for a deleted release.
    pub deleted_releases: u64,
    /// Distinct archives of the releases.
    pub archives: u64,
    /// Distinct blobs of these archives.
    pub blobs: u64,
    /// Size of these blobs.
    pub bytes: u64,
    /// Everything that could not be confirmed. Empty means intact.
    pub problems: Vec<Problem>,
}

fn digests(directory: PathBuf) -> Result<Vec<(String, PathBuf, fs::Metadata)>> {
    let mut rows = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str()
            && check_digest(name).is_ok()
        {
            rows.push((name.to_owned(), entry.path(), entry.metadata()?));
        }
    }
    Ok(rows)
}

impl Registry {
    fn stored_blobs(&self) -> Result<Vec<(String, PathBuf, fs::Metadata)>> {
        let mut rows = Vec::new();
        for entry in fs::read_dir(self.directory("objects"))? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                rows.extend(digests(entry.path())?);
            }
        }
        Ok(rows)
    }

    /// Remove archives and blobs that no release uses. Entries younger than
    /// `grace` stay, because a remote publication sends its blobs first.
    /// Any unreadable record stops collection before it removes anything.
    pub fn collect(&self, grace: Duration, dry_run: bool) -> Result<Collection> {
        let guard = self.exclude()?;
        let mut used = HashSet::new();
        self.each_record(|_, record| {
            let (release, deleted) = record?;
            if !deleted {
                used.insert(release.artifact.sha256);
            }
            Ok(())
        })?;
        let now = SystemTime::now();
        let expired = |metadata: &fs::Metadata| -> io::Result<bool> {
            let modified = metadata.modified()?;
            Ok(grace.is_zero() || now.duration_since(modified).is_ok_and(|age| age >= grace))
        };
        let mut unused = Vec::new();
        let mut kept = HashSet::new();
        for (digest, path, metadata) in digests(self.directory("archives"))? {
            if !used.contains(&digest) && expired(&metadata)? {
                unused.push((path, metadata.len()));
                continue;
            }
            let layout: Layout = read_json(&path, MAX_LAYOUT_BYTES)?;
            layout.validate(u64::MAX)?;
            kept.extend(layout.blobs().into_iter().map(|blob| blob.sha256));
        }
        let mut report = Collection {
            dry_run,
            archives: unused.len() as u64,
            ..Collection::default()
        };
        for (digest, path, metadata) in self.stored_blobs()? {
            if !kept.contains(&digest) && expired(&metadata)? {
                report.blobs += 1;
                unused.push((path, metadata.len()));
            }
        }
        // Layouts come first, so an interruption leaves unused blobs, never a
        // layout without its blobs.
        for (path, bytes) in unused {
            report.bytes += bytes;
            if !dry_run {
                fs::remove_file(path)?;
            }
        }
        let (files, bytes) = self.sweep(&guard, dry_run)?;
        report.abandoned_files = files;
        report.bytes += bytes;
        self.forget();
        Ok(report)
    }

    /// Check every release record, layout and referenced blob. Publishing the
    /// same archive again replaces damaged and missing blobs.
    pub fn verify(&self) -> Result<Verification> {
        let _guard = self.share_read()?;
        let mut report = Verification::default();
        let mut problems = BTreeSet::new();
        let policy = self.publishers()?;
        let mut archives: BTreeMap<String, Vec<(String, crate::Artifact)>> = BTreeMap::new();
        self.each_record(|reference, record| {
            match record {
                Ok((_, true)) => report.deleted_releases += 1,
                Ok((release, false)) => {
                    report.releases += 1;
                    report.signed_releases += u64::from(!release.signatures.is_empty());
                    let signers = release.signers();
                    let trusted = policy.as_ref().map(|policy| policy.check(&release));
                    let problem = match (signers, trusted) {
                        (Err(error), _) => Some(("signature", error)),
                        (_, Some(Err(error))) => Some(("publisher", error)),
                        _ => None,
                    };
                    if let Some((kind, error)) = problem {
                        problems.insert(Problem {
                            kind,
                            id: release.reference.clone(),
                            detail: error.to_string(),
                            releases: vec![release.reference.clone()],
                        });
                    }
                    archives
                        .entry(release.artifact.sha256.clone())
                        .or_default()
                        .push((release.reference, release.artifact));
                }
                // A concurrent deletion replaces the record in place.
                Err(error) => {
                    problems.insert(Problem {
                        kind: "release",
                        id: reference.to_string(),
                        detail: error.to_string(),
                        releases: vec![reference.to_string()],
                    });
                }
            }
            Ok(())
        })?;
        let mut archive_releases: Vec<Vec<String>> = Vec::new();
        let mut blobs: BTreeMap<Blob, Vec<usize>> = BTreeMap::new();
        for (digest, users) in archives {
            let releases: Vec<_> = users.iter().map(|(name, _)| name.clone()).collect();
            let checked = read_json::<Layout>(&self.archive_path(&digest)?, MAX_LAYOUT_BYTES)
                .and_then(|layout| Plan::new(layout, u64::MAX))
                .and_then(|plan| {
                    if users.iter().all(|(_, row)| *row == plan.layout.artifact) {
                        Ok(plan)
                    } else {
                        Err(Error::Integrity("release and layout binding"))
                    }
                });
            match checked {
                Ok(plan) => {
                    report.archives += 1;
                    let archive_idx = archive_releases.len();
                    archive_releases.push(releases);
                    for blob in plan.layout.blobs() {
                        blobs.entry(blob).or_default().push(archive_idx);
                    }
                }
                Err(error) => {
                    problems.insert(Problem {
                        kind: "archive",
                        id: digest,
                        detail: error.to_string(),
                        releases,
                    });
                }
            }
        }
        let blobs: Vec<_> = blobs.into_iter().collect();
        report.blobs = blobs.len() as u64;
        report.bytes = blobs.iter().map(|(blob, _)| blob.bytes).sum();
        self.observer()
            .start(crate::Step::Checking, Some(report.bytes));
        let damaged = Mutex::new(problems);
        parallel(&blobs, 8, |(blob, archive_indices)| {
            if let Err(error) = self.load_blob(blob) {
                let releases: Vec<String> = archive_indices
                    .iter()
                    .flat_map(|&idx| archive_releases[idx].iter().cloned())
                    .collect();
                let mut problems = damaged
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                problems.insert(Problem {
                    kind: "blob",
                    id: blob.sha256.clone(),
                    detail: match error {
                        Error::Missing(_) => "the blob is missing".into(),
                        error => error.to_string(),
                    },
                    releases,
                });
            }
            self.observer().advance(blob.bytes);
            Ok(())
        })?;
        report.problems = damaged
            .into_inner()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .into_iter()
            .collect();
        Ok(report)
    }
}
