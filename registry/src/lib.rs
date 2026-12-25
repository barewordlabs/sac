//! Publish sealed SAC archives under names that never change, and get them back
//! byte for byte.
//!
//! A [`Connection`] uses a registry in any place: a directory, a server or an
//! OCI repository. Its address, a [`Locator`], selects which. Versions of an
//! archive share the storage that they have in common, and signatures let
//! readers check a publisher without trusting the registry.
//!
//! ```
//! use sac::resources::{ArchiveReader, Limits, path_from_str};
//! use sac_registry::{Connection, Credentials, Settings, trust::{Policy, SigningKey}};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let work = tempfile::tempdir()?;
//! # let mut store = sac::MemoryStore::sealed();
//! # let mut builder = sac::resources::ArchiveBuilder::new(&mut store);
//! # builder.add_file(&path_from_str("guide/start.txt")?, b"Hello")?;
//! # let snapshot = builder.finish()?;
//! # store.publish(snapshot)?;
//! # let archive = store.as_bytes();
//! std::fs::write(work.path().join("docs.sac"), archive)?;
//!
//! // `https://registry.example` or `oci://ghcr.io/team/archives` work as well.
//! let address = work.path().join("registry").display().to_string();
//! let registry = Connection::create(&address.parse()?, Credentials::Anonymous, Settings::default())?;
//!
//! let key = SigningKey::generate()?;
//! let publisher = key.public();
//! let name = "team/docs@1".parse()?;
//! registry.publish(&name, None, work.path().join("docs.sac"), &[key])?;
//!
//! // A reader who knows the key needs to trust nothing else.
//! let registry = registry.with_trust(Some(Policy::for_keys([publisher])));
//! let release = registry.resolve(&name)?;
//! let store = registry.read(&release)?;
//! let snapshot = store.reader().snapshot().ok_or("no snapshot")?;
//! let archive = ArchiveReader::open(&store, snapshot, Limits::default())?;
//! let text = archive.read_range(&path_from_str("guide/start.txt")?, 0, 5)?;
//! assert_eq!(text, b"Hello");
//! # Ok(())
//! # }
//! ```
//!
//! - [`Connection`]: publish, resolve, list, fetch, read and copy
//! - [`trust`]: signing keys, signatures and policies
//! - [`Registry`]: a registry directory, with its maintenance
//! - [`server`]: serve a directory over HTTP
//! - [`Backend`]: keep releases in a place of your own
//!
//! `registry/FORMAT.md` in the repository defines the storage and the protocols.
#![warn(missing_docs)]

mod archive;
mod backend;
mod cache;
mod connection;
mod durable;
#[cfg(test)]
mod fixture;
#[cfg(fuzzing)]
pub mod fuzzing;
pub mod http;
mod layout;
mod legacy;
mod maintenance;
mod metrics;
pub mod oci;
mod progress;
pub mod server;
mod spool;
mod store;
mod transfer;
pub mod trust;

pub use archive::{ArchiveReader, open_release};
pub use backend::{Archive, Backend, Load, Settings};
pub use connection::{Connection, Locator};
pub use layout::{Blob, Layout};
pub use legacy::{Upgrade, upgrade};
pub use maintenance::{Collection, Problem, Verification};
pub use oci::Credentials;
pub use progress::{Observer, Step};
pub use store::Registry;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{collections::BTreeMap, fmt, str::FromStr};

/// The largest archive that is accepted unless a caller says otherwise: 8 GiB.
pub const DEFAULT_MAX_BYTES: u64 = 8 << 30;
/// Releases that one catalog page can hold.
pub const MAX_PAGE: usize = 1000;
const MAX_LAYOUT_BYTES: u64 = 16 << 20;
const MAX_RECORD_BYTES: u64 = 256 << 10;
const MAX_LIST_BYTES: u64 = 16 << 20;
const MAX_BLOB_BYTES: u64 = 16 << 20;
const MAX_FRAMES: u64 = 10_000_000;
const MAX_CHUNKS: usize = 65_536;

/// Why an operation on a registry failed. Each message is complete, and
/// [`Error::code`] gives a stable word for programs.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The input makes no sense, whatever the registry holds.
    #[error("{0}")]
    Invalid(String),
    /// The directory exists but is no registry, or does not exist.
    #[error("there is no registry at {0}")]
    NoRegistry(String),
    /// The registry has no such release, archive or rule.
    #[error("not found: {0}")]
    NotFound(String),
    /// The release existed. Its name stays reserved.
    #[error("{0} was deleted")]
    Deleted(String),
    /// The name belongs to something else. The text is a complete sentence.
    #[error("{0}")]
    Conflict(String),
    /// The input exceeds the named limit.
    #[error("limit exceeded: {0}")]
    Limit(&'static str),
    /// Stored or received data is not what its digest or record says.
    #[error("integrity check failed: {0}")]
    Integrity(&'static str),
    /// A publication names this many blobs that the registry does not have.
    #[error("the archive needs {0} blobs that are missing or damaged")]
    Missing(usize),
    /// A trust policy does not accept the publisher.
    #[error("untrusted release: {0}")]
    Untrusted(String),
    /// The registry does not permit this with the given credentials.
    #[error("access denied: {0}")]
    Denied(String),
    /// The registry cannot be reached, or it answered in an unexpected way.
    #[error("{0}")]
    Transport(String),
    /// An operating-system error on this machine.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// The archive itself is damaged, unsupported or too large.
    #[error(transparent)]
    Sac(#[from] sac::Error),
    /// A record is not valid JSON of the expected form.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}
/// The result of an operation on a registry.
pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// A stable word for programs. The `sac` command uses the same words.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Invalid(_) => "Invalid",
            Self::NoRegistry(_) | Self::NotFound(_) => "NotFound",
            Self::Deleted(_) => "Deleted",
            Self::Conflict(_) => "Conflict",
            Self::Limit(_) | Self::Sac(sac::Error::Limit(_)) => "LimitExceeded",
            Self::Sac(error) if sac::resources::NoSuchResource::cause_of(error).is_some() => {
                "NotFound"
            }
            Self::Io(_) | Self::Sac(sac::Error::Io(_)) => "Io",
            Self::Sac(sac::Error::Unsupported(_)) => "Unsupported",
            Self::Integrity(_) | Self::Missing(_) | Self::Sac(_) | Self::Json(_) => "Integrity",
            Self::Untrusted(_) => "Untrusted",
            Self::Denied(_) => "Denied",
            Self::Transport(_) => "Transport",
        }
    }

    /// Another archive has this name.
    fn taken(reference: &Reference) -> Self {
        Self::Conflict(format!(
            "{reference} already names another archive, and a release never changes; publish a new version"
        ))
    }
}

/// Selects one page of a catalog. Releases are ordered by namespace, name and
/// version. A page can hold fewer releases than its limit and still have a
/// next page.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    /// Keep releases whose archive declares this profile.
    pub profile: Option<String>,
    /// Requires `profile`.
    pub version: Option<u32>,
    /// Keep releases whose archive has this tag in its metadata.
    pub tag: Option<String>,
    /// Keep references that start with this text, such as `team/`.
    pub prefix: Option<String>,
    /// Continue after this reference.
    pub after: Option<String>,
    /// The largest number of releases in one page. Backends can return fewer.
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

/// One page of a catalog.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    /// The releases, in order.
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
}

/// An exact `namespace/name@version` coordinate.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Reference {
    /// The part before the slash, often a team or an owner.
    pub namespace: String,
    /// The part between the slash and the at sign.
    pub name: String,
    /// The part after the at sign. It is a name and has no numeric order.
    pub version: String,
}

impl FromStr for Reference {
    type Err = Error;
    fn from_str(value: &str) -> Result<Self> {
        let incomplete = |missing: &str| {
            Error::Invalid(format!(
                "a release is written NAMESPACE/NAME@VERSION, and this has no {missing}"
            ))
        };
        let (name, version) = value
            .split_once('@')
            .ok_or_else(|| incomplete("@VERSION"))?;
        let (namespace, name) = name
            .split_once('/')
            .ok_or_else(|| incomplete("NAMESPACE/"))?;
        Self::new(namespace, name, version)
    }
}

impl Reference {
    /// Check and join three parts. Each has 1 to 128 lowercase ASCII letters,
    /// digits, dots, underscores and hyphens.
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
    Error::Invalid(
        "each part of NAMESPACE/NAME@VERSION takes lowercase letters, digits, dots, underscores and hyphens".into(),
    )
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

/// A profile that an archive declares: a contract about its content.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// Name of the profile, such as `org.example.dataset`.
    pub id: String,
    /// Version of the profile.
    pub version: u32,
    /// Object ID of the profile's root.
    pub root_id: String,
}

/// A value that the catalog copies from an archive's metadata.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum Annotation {
    /// One text, such as a title.
    Text(String),
    /// Several texts, such as tags.
    List(Vec<String>),
}

/// What an archive is, apart from its name.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    /// Digest of the complete archive file.
    pub sha256: String,
    /// Length of the complete archive file.
    pub bytes: u64,
    /// Object ID of the archive's snapshot: its complete content.
    pub snapshot_id: String,
    /// Object ID of the archive's commit.
    pub commit_id: String,
    /// The profiles that the archive declares.
    pub profiles: Vec<Profile>,
    /// Title, description and tags from the archive's metadata.
    pub annotations: BTreeMap<String, Annotation>,
}

/// A name that was given to an archive, and who vouches for that.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    /// The name, as [`Reference`] writes it.
    pub reference: String,
    /// The archive.
    pub artifact: Artifact,
    /// The profile that this release is mainly for.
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
