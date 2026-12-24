//! The SAC Registry separates immutable releases and exact file encodings from
//! a shared store of SAC objects. Application profile semantics stay with their owners.
mod archive;
mod cache;
mod durable;
#[cfg(test)]
mod fixture;
#[cfg(fuzzing)]
pub mod fuzzing;
pub mod http;
mod layout;
mod legacy;
mod maintenance;
pub mod oci;
pub mod server;
mod store;
mod transfer;
pub mod trust;

pub use archive::{ArchiveReader, open_release};
pub use legacy::{Upgrade, upgrade};
pub use maintenance::{Collection, Problem, Verification};
pub use store::{Registry, Registry as FilesystemRegistry};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{collections::BTreeMap, fmt, str::FromStr};

pub const DEFAULT_MAX_BYTES: u64 = 8 << 30;
/// Releases that one catalog page can hold.
pub const MAX_PAGE: usize = 1000;
const MAX_LAYOUT_BYTES: u64 = 16 << 20;
const MAX_RECORD_BYTES: u64 = 256 << 10;
const MAX_LIST_BYTES: u64 = 16 << 20;
const MAX_BLOB_BYTES: u64 = 16 << 20;
const MAX_FRAMES: u64 = 10_000_000;
const MAX_CHUNKS: usize = 65_536;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid registry input: {0}")]
    Invalid(String),
    #[error("registry entry not found: {0}")]
    NotFound(String),
    #[error("release was deleted: {0}")]
    Deleted(String),
    #[error("immutable registry entry already exists: {0}")]
    Conflict(String),
    #[error("registry limit exceeded: {0}")]
    Limit(&'static str),
    #[error("registry integrity check failed: {0}")]
    Integrity(&'static str),
    #[error("the archive needs {0} blobs that are missing or damaged")]
    Missing(usize),
    #[error("untrusted release: {0}")]
    Untrusted(String),
    #[error("registry access denied: {0}")]
    Denied(String),
    #[error("registry transport: {0}")]
    Transport(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Sac(#[from] sac::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}
pub type Result<T> = std::result::Result<T, Error>;

/// Selects one page of a catalog. Releases are ordered by namespace, name and
/// version. A page can hold fewer releases than its limit and still have a
/// next page.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub profile: Option<String>,
    /// Requires `profile`.
    pub version: Option<u32>,
    pub tag: Option<String>,
    /// Keep references that start with this text, such as `team/`.
    pub prefix: Option<String>,
    /// Continue after this reference.
    pub after: Option<String>,
    pub limit: Option<usize>,
}

impl Query {
    fn validate(&self) -> Result<()> {
        if self.version.is_some() && self.profile.is_none() {
            return Err(Error::Invalid("select a profile before its version".into()));
        }
        if self.limit == Some(0) {
            return Err(Error::Invalid("a page needs a positive limit".into()));
        }
        Ok(())
    }

    fn page_limit(&self) -> usize {
        self.limit.unwrap_or(MAX_PAGE).min(MAX_PAGE)
    }

    /// Whether references that start with `head` can have the wanted prefix.
    fn may_contain(&self, head: &str) -> bool {
        self.prefix
            .as_deref()
            .is_none_or(|prefix| head.starts_with(prefix) || is_partial(head, prefix))
    }
}

/// `head` ends where more of a reference follows, so a longer prefix can match.
fn is_partial(head: &str, prefix: &str) -> bool {
    head.ends_with(['/', '@']) && prefix.starts_with(head)
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub releases: Vec<Release>,
    /// Pass this as `after` to get the next page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    /// References that a client's trust policy refused. A registry never sends
    /// this list.
    #[serde(skip)]
    pub untrusted: Vec<String>,
    /// References whose records could not be read. Run `verify` for details.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub damaged: Vec<String>,
    #[serde(skip)]
    last: Option<String>,
}

/// An exact `namespace/name@version` coordinate.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Reference {
    pub namespace: String,
    pub name: String,
    pub version: String,
}

impl FromStr for Reference {
    type Err = Error;
    fn from_str(value: &str) -> Result<Self> {
        let (name, version) = value.split_once('@').ok_or_else(reference_error)?;
        let (namespace, name) = name.split_once('/').ok_or_else(reference_error)?;
        Self::new(namespace, name, version)
    }
}

impl Reference {
    pub fn new(namespace: &str, name: &str, version: &str) -> Result<Self> {
        for part in [namespace, name, version] {
            if !valid_part(part) {
                return Err(reference_error());
            }
        }
        Ok(Self {
            namespace: namespace.into(),
            name: name.into(),
            version: version.into(),
        })
    }

    fn key(&self) -> Result<String> {
        Self::new(&self.namespace, &self.name, &self.version)?;
        let mut hash = Sha256::new();
        hash.update(b"SAC registry release v1\0");
        hash.update(self.to_string().as_bytes());
        Ok(hex::encode(hash.finalize()))
    }
}

fn valid_part(part: &str) -> bool {
    (1..=128).contains(&part.len())
        && part != "."
        && part != ".."
        && part
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

fn reference_error() -> Error {
    Error::Invalid("expected namespace/name@version with lowercase ASCII letters, digits, dots, underscores, or hyphens".into())
}

impl fmt::Display for Reference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}/{}@{}",
            self.namespace, self.name, self.version
        )
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub id: String,
    pub version: u32,
    pub root_id: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum Annotation {
    Text(String),
    List(Vec<String>),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub sha256: String,
    pub bytes: u64,
    pub snapshot_id: String,
    pub commit_id: String,
    pub profiles: Vec<Profile>,
    pub annotations: BTreeMap<String, Annotation>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub reference: String,
    pub artifact: Artifact,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Publishers that vouch for this record, ordered by key.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<trust::Signature>,
}

impl Release {
    fn validate(&self) -> Result<Reference> {
        let reference = self.reference.parse()?;
        self.artifact.validate()?;
        if self.signatures.len() > trust::MAX_SIGNATURES
            || !self
                .signatures
                .windows(2)
                .all(|rows| rows[0].key < rows[1].key)
        {
            return Err(Error::Integrity("release signature list"));
        }
        if let Some(profile) = &self.profile
            && !self.artifact.profiles.iter().any(|row| row.id == *profile)
        {
            return Err(Error::Invalid(format!("snapshot has no profile {profile}")));
        }
        Ok(reference)
    }

    /// Whether the query's filters, apart from paging, accept this release.
    pub fn matches(&self, query: &Query) -> bool {
        let tag = |tag: &String| {
            matches!(self.artifact.annotations.get("sac.registry.tags"),
                Some(Annotation::List(tags)) if tags.contains(tag))
        };
        query.profile.as_ref().is_none_or(|id| {
            self.artifact.profiles.iter().any(|row| {
                row.id == *id && query.version.is_none_or(|version| row.version == version)
            })
        }) && query.tag.as_ref().is_none_or(tag)
            && query
                .prefix
                .as_ref()
                .is_none_or(|prefix| self.reference.starts_with(prefix))
    }
}

impl Artifact {
    fn validate(&self) -> Result<()> {
        check_digest(&self.sha256)?;
        check_digest(&self.snapshot_id)?;
        check_digest(&self.commit_id)?;
        if !self.profiles.windows(2).all(|rows| rows[0].id < rows[1].id) {
            return Err(Error::Integrity("profile declaration order"));
        }
        for profile in &self.profiles {
            check_digest(&profile.root_id)?;
        }
        Ok(())
    }
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn check_digest(value: &str) -> Result<()> {
    if value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(Error::Invalid("expected a lowercase 256-bit digest".into()))
    }
}
