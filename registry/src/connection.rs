//! One way to use every kind of registry.
use crate::{
    Backend, Error, Page, Query, Reference, Registry, Release, Result, Settings,
    archive::open_release,
    backend::Archive,
    http, oci,
    progress::Step,
    spool::Spool,
    trust::{Policy, SigningKey},
};
use sac::v1::PositionalStore;
use std::{
    fmt,
    path::{Path, PathBuf},
    str::FromStr,
};

/// Where a registry is.
///
/// - `./registry` or `file:///srv/registry`: a directory on this machine
/// - `https://registry.example`: a server that `sac registry serve` runs
/// - `oci://ghcr.io/team/archives`: a repository in an OCI registry
///
/// Plain HTTP is for this machine only: `http://127.0.0.1:8788` and
/// `oci+http://127.0.0.1:5000/archives`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Locator {
    /// A registry directory on this machine.
    Directory(PathBuf),
    /// The `http://` or `https://` URL of a server.
    Http(String),
    /// The `oci://` or `oci+http://` address of a repository.
    Oci(String),
}

impl FromStr for Locator {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self> {
        let scheme = text.split_once("://").map(|(scheme, _)| scheme);
        Ok(match scheme {
            Some("http" | "https") => Self::Http(text.into()),
            Some("oci" | "oci+http") => Self::Oci(text.into()),
            Some("file") => {
                let path = reqwest::Url::parse(text)
                    .ok()
                    .filter(|url| url.query().is_none() && url.fragment().is_none())
                    // Without any path, the URL would mean the whole disk.
                    .filter(|_| text.len() > "file:///".len())
                    .and_then(|url| url.to_file_path().ok());
                Self::Directory(path.ok_or_else(|| Error::Invalid("expected file:///PATH".into()))?)
            }
            // A path can hold "://", but a mistyped address is more likely.
            Some(_) => {
                return Err(Error::Invalid(format!(
                    "{text} is not a registry; use a directory, https://, oci:// or file://"
                )));
            }
            None if text.is_empty() => {
                return Err(Error::Invalid("the registry address is empty".into()));
            }
            None => Self::Directory(text.into()),
        })
    }
}

impl fmt::Display for Locator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Directory(path) => path.display().fmt(formatter),
            Self::Http(url) | Self::Oci(url) => formatter.write_str(url),
        }
    }
}

/// A registry, and whom to trust in it.
///
/// Every record that this returns names the release that was asked for, and
/// carries only valid signatures. With a [`Policy`], it also has a signature
/// of a publisher who may use its name, whatever the registry claims.
///
/// ```no_run
/// use sac_registry::{Connection, Credentials, Settings};
/// # fn main() -> sac_registry::Result<()> {
/// let registry = Connection::open(
///     &"https://registry.example".parse()?,
///     Credentials::Anonymous,
///     Settings::default(),
/// )?;
/// let release = registry.resolve(&"team/docs@1".parse()?)?;
/// registry.fetch(&release, "docs.sac")?;
/// # Ok(())
/// # }
/// ```
pub struct Connection {
    backend: Box<dyn Backend>,
    trust: Option<Policy>,
}

impl Connection {
    /// Use a backend of your own, or a [`Registry`] that you have open.
    pub fn new(backend: impl Backend + 'static) -> Self {
        Self {
            backend: Box::new(backend),
            trust: None,
        }
    }

    /// Open an existing registry. A directory is opened for reading.
    pub fn open(
        locator: &Locator,
        credentials: oci::Credentials,
        settings: Settings,
    ) -> Result<Self> {
        match locator {
            Locator::Directory(path) => {
                let registry = Registry::open(path, settings.maximum)?;
                Ok(Self::new(registry.with_observer(settings.observer)))
            }
            _ => Self::remote(locator, credentials, settings),
        }
    }

    /// Open a registry for publishing, and create the directory of a new one.
    pub fn create(
        locator: &Locator,
        credentials: oci::Credentials,
        settings: Settings,
    ) -> Result<Self> {
        match locator {
            Locator::Directory(path) => {
                let registry = Registry::create(path, settings.maximum)?;
                Ok(Self::new(registry.with_observer(settings.observer)))
            }
            _ => Self::remote(locator, credentials, settings),
        }
    }

    fn remote(
        locator: &Locator,
        credentials: oci::Credentials,
        settings: Settings,
    ) -> Result<Self> {
        match locator {
            Locator::Http(url) => {
                let token = match &credentials {
                    oci::Credentials::Token(token) => Some(token.as_str()),
                    _ => None,
                };
                Ok(Self::new(
                    http::Client::new(url, token)?.with_settings(settings),
                ))
            }
            Locator::Oci(url) => Ok(Self::new(
                oci::Client::new(url, credentials)?.with_settings(settings),
            )),
            Locator::Directory(_) => unreachable!("a directory is not remote"),
        }
    }

    /// Accept only releases that this policy permits. `None` accepts every
    /// release with valid signatures or none.
    #[must_use]
    pub fn with_trust(self, trust: Option<Policy>) -> Self {
        Self { trust, ..self }
    }

    fn settings(&self) -> &Settings {
        self.backend.settings()
    }

    /// Accept a record only as an answer to the question that was asked.
    fn admit(&self, release: &Release) -> Result<()> {
        match &self.trust {
            Some(policy) => policy.check(release).map(|_| ()),
            None => release.signers().map(|_| ()),
        }
    }

    /// The record of a release.
    pub fn resolve(&self, reference: &Reference) -> Result<Release> {
        let release = self.backend.resolve(reference)?;
        if release.validate()? != *reference {
            return Err(Error::Integrity("release binding"));
        }
        self.admit(&release)?;
        Ok(release)
    }

    /// One page of releases. Releases that the policy refuses are named in
    /// [`Page::untrusted`].
    pub fn list(&self, query: &Query) -> Result<Page> {
        query.validate()?;
        let mut page = self.backend.list(query)?;
        for release in &page.releases {
            release.validate()?;
            if !release.matches(query) {
                return Err(Error::Integrity("catalog filter"));
            }
        }
        // Without progress, a caller that wants every page would never end.
        if let Some(next) = &page.next {
            let next: Reference = next.parse()?;
            let after = query.after.as_deref().map(str::parse).transpose()?;
            if after.is_some_and(|after: Reference| next <= after) {
                return Err(Error::Integrity("catalog order"));
            }
        }
        if let Some(policy) = &self.trust {
            policy.filter(&mut page)?;
        } else {
            let releases = std::mem::take(&mut page.releases);
            for release in releases {
                match release.signers() {
                    Ok(_) => page.releases.push(release),
                    Err(_) => page.damaged.push(release.reference),
                }
            }
        }
        Ok(page)
    }

    /// Publish the sealed archive in a file under a name that never changes.
    /// Publishing the same archive again is no error: it repairs damaged
    /// storage and adds signatures.
    pub fn publish(
        &self,
        reference: &Reference,
        profile: Option<&str>,
        archive: impl AsRef<Path>,
        keys: &[SigningKey],
    ) -> Result<Release> {
        let release = self
            .backend
            .publish_file(reference, profile, archive.as_ref(), keys)?;
        if release.validate()? != *reference {
            return Err(Error::Integrity("release binding"));
        }
        release.signers()?;
        Ok(release)
    }

    /// Write the archive of a release to a new file.
    pub fn fetch(&self, release: &Release, output: impl AsRef<Path>) -> Result<()> {
        self.check_size(release)?;
        self.backend.fetch_release(release, output.as_ref())
    }

    /// Read parts of a release without fetching all of it. The archive must
    /// hold the snapshot and commit that the release names, and every object
    /// that is read is authenticated.
    pub fn read(&self, release: &Release) -> Result<PositionalStore<Archive<'_>>> {
        self.check_size(release)?;
        open_release(self.backend.open_archive(release)?, release)
    }

    /// Like [`Self::read`], for a visit to most of the archive. Nothing is
    /// received twice, and it stays in a temporary file for as long as the
    /// result is open.
    pub fn read_all(&self, release: &Release) -> Result<PositionalStore<Archive<'_>>> {
        if self.backend.is_local() {
            return self.read(release);
        }
        self.check_size(release)?;
        let archive = Spool::new(self.backend.open_archive(release)?, self.settings().maximum)?;
        open_release(Archive::new(archive)?, release)
    }

    /// Copy a release with its signatures. Only blobs that the other registry
    /// lacks are transferred, and its own policy decides whether it accepts
    /// the release.
    pub fn copy_to(&self, other: &Self, reference: &Reference) -> Result<Release> {
        let release = self.resolve(reference)?;
        self.check_size(&release)?;
        let layout = self.backend.layout(&release)?;
        layout.validate(self.settings().maximum)?;
        if layout.artifact != release.artifact {
            return Err(Error::Integrity("release and layout binding"));
        }
        // What the other registry has already is not known yet.
        self.settings().observer.start(Step::Receiving, None);
        let copied = other.backend.publish_layout(&release, &layout, &|blob| {
            let data = self.backend.blob(blob)?;
            blob.check(&data)?;
            Ok(data)
        })?;
        let complete = release
            .signatures
            .iter()
            .all(|row| copied.signatures.contains(row));
        if !copied.same_content(&release) || !complete {
            return Err(Error::Integrity("published release binding"));
        }
        copied.signers()?;
        Ok(copied)
    }

    fn check_size(&self, release: &Release) -> Result<()> {
        self.admit(release)?;
        if release.artifact.bytes > self.settings().maximum {
            return Err(Error::Limit("archive size (see --max-bytes)"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_select_the_kind_of_registry() {
        let parse = |text: &str| text.parse::<Locator>();
        for path in ["registry", "./a b", "/srv/sac", "C:/sac", "oci"] {
            assert_eq!(parse(path).unwrap(), Locator::Directory(path.into()));
        }
        for url in ["https://a.example/b", "http://127.0.0.1:1"] {
            assert_eq!(parse(url).unwrap(), Locator::Http(url.into()));
        }
        for url in ["oci://ghcr.io/a/b", "oci+http://localhost:5000/a"] {
            assert_eq!(parse(url).unwrap(), Locator::Oci(url.into()));
        }
        #[cfg(unix)]
        assert_eq!(
            parse("file:///srv/a%20b").unwrap(),
            Locator::Directory("/srv/a b".into())
        );
        for text in [
            "",
            "ftp://a",
            "htps://a.example",
            "file:///a?b",
            "file://",
            "file:///",
        ] {
            assert!(parse(text).is_err(), "{text}");
        }
    }
}
