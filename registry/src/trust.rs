//! Publisher identity: signing keys, release signatures and trust policies.
//!
//! A signature covers the complete release record, so it cannot be moved to
//! another name, version, archive or description. See `registry/FORMAT.md`.
use crate::{
    Annotation, Error, MAX_RECORD_BYTES, Page, Reference, Release, Result,
    durable::{barrier, flush_directory},
    store::read_json,
};
use sac::{
    ObjectHash,
    cbor::{Value, encode},
    v1::attestation::{parse_cose_sign1, public_key_ed25519, sign_ed25519},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs,
    io::{self, Write as _},
    path::Path,
    str::FromStr,
};
use zeroize::{Zeroize as _, Zeroizing};

const STATEMENT: &str = "sac.registry.release/v1";
const POLICY_FORMAT: &str = "sac.registry.trust/v1";
const SECRET_PREFIX: &str = "sac-ed25519-secret:";
/// Signatures that one release can carry.
pub(crate) const MAX_SIGNATURES: usize = 16;

/// An Ed25519 public key, written as `ed25519:HEX`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct PublicKey([u8; 32]);

impl fmt::Display for PublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "ed25519:{}", hex::encode(self.0))
    }
}

impl FromStr for PublicKey {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self> {
        let mut key = [0; 32];
        text.strip_prefix("ed25519:")
            .filter(|digits| !digits.bytes().any(|byte| byte.is_ascii_uppercase()))
            .and_then(|digits| hex::decode_to_slice(digits, &mut key).ok())
            .ok_or_else(|| {
                Error::Invalid(
                    "expected a public key as ed25519: and 64 lowercase hexadecimal digits".into(),
                )
            })?;
        Ok(Self(key))
    }
}

impl TryFrom<String> for PublicKey {
    type Error = Error;
    fn try_from(text: String) -> Result<Self> {
        text.parse()
    }
}

impl From<PublicKey> for String {
    fn from(key: PublicKey) -> Self {
        key.to_string()
    }
}

/// A publisher's secret key. It has no `Debug` or `Display` form and zeroizes
/// its key bytes on drop.
pub struct SigningKey([u8; 32]);

impl Drop for SigningKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl SigningKey {
    /// Create a key from the operating system's random source.
    pub fn generate() -> Result<Self> {
        let mut secret = [0; 32];
        getrandom::fill(&mut secret).map_err(|error| io::Error::other(error.to_string()))?;
        Ok(Self(secret))
    }

    /// The key that others use to check signatures. It is safe to share.
    pub fn public(&self) -> PublicKey {
        PublicKey(public_key_ed25519(&self.0))
    }

    /// Write the key to a new file that only its owner can read.
    pub fn save(&self, path: &Path) -> Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(path).map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                crate::store::already_exists(path)
            } else {
                error.into()
            }
        })?;
        let encoded = Zeroizing::new(hex::encode(self.0));
        writeln!(
            file,
            "# SAC registry signing key. Anyone who can read this file can publish as you.\n# Public key: {}\n{SECRET_PREFIX}{}",
            self.public(),
            encoded.as_str()
        )?;
        file.sync_all()?;
        let parent = crate::store::parent(path);
        flush_directory(parent)?;
        barrier(parent)?;
        Ok(())
    }

    /// Read a key file, and refuse one that other users can read.
    pub fn load(path: &Path) -> Result<Self> {
        let named = |problem: &str| Error::Invalid(format!("{}: {problem}", path.display()));
        let file = fs::File::open(path).map_err(|error| named(&error.to_string()))?;
        #[cfg(unix)]
        if std::os::unix::fs::PermissionsExt::mode(&file.metadata()?.permissions()) & 0o077 != 0 {
            return Err(named(
                "other users can access this signing key; run chmod 600 on it",
            ));
        }
        let mut text = Zeroizing::new(Vec::new());
        crate::transfer::copy_bounded(file, &mut *text, 4096)?;
        let mut secret = [0; 32];
        std::str::from_utf8(&text)
            .ok()
            .and_then(|text| {
                let mut lines = text
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty() && !line.starts_with('#'));
                let line = lines.next()?.strip_prefix(SECRET_PREFIX)?;
                hex::decode_to_slice(line, &mut secret).ok()?;
                lines.next().is_none().then_some(())
            })
            .ok_or_else(|| named("not a SAC registry signing key"))?;
        Ok(Self(secret))
    }

    /// Vouch for a release: its name, archive, profile, title and tags.
    pub fn sign(&self, release: &Release) -> Result<Signature> {
        let (purpose, snapshot) = statement(release)?;
        Ok(Signature {
            key: self.public(),
            cose: hex::encode(sign_ed25519(&self.0, &purpose, snapshot)?),
        })
    }
}

/// One publisher's signature of a release record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    /// The key that signed.
    pub key: PublicKey,
    /// A SAC1 COSE Sign1 attestation in hexadecimal.
    pub cose: String,
}

/// The signed purpose and snapshot of a release. The purpose holds a digest of
/// every field that the record has, apart from its signatures.
fn statement(release: &Release) -> Result<(String, ObjectHash)> {
    let digest = |text: &str| -> Result<Vec<u8>> {
        crate::check_digest(text)?;
        hex::decode(text).map_err(|_| Error::Integrity("release digest"))
    };
    let artifact = &release.artifact;
    let snapshot = digest(&artifact.snapshot_id)?;
    let profiles = artifact
        .profiles
        .iter()
        .map(|row| {
            Ok(Value::Array(vec![
                Value::Text(row.id.clone()),
                Value::Uint(row.version.into()),
                Value::Bytes(digest(&row.root_id)?),
            ]))
        })
        .collect::<Result<_>>()?;
    let annotations = artifact
        .annotations
        .iter()
        .map(|(key, value)| {
            let value = match value {
                Annotation::Text(text) => Value::Text(text.clone()),
                Annotation::List(items) => {
                    Value::Array(items.iter().cloned().map(Value::Text).collect())
                }
            };
            Value::Array(vec![Value::Text(key.clone()), value])
        })
        .collect();
    let record = Value::Array(vec![
        Value::Text(STATEMENT.into()),
        Value::Text(release.reference.clone()),
        Value::Bytes(digest(&artifact.sha256)?),
        Value::Uint(artifact.bytes),
        Value::Bytes(snapshot.clone()),
        Value::Bytes(digest(&artifact.commit_id)?),
        release.profile.clone().map_or(Value::Null, Value::Text),
        Value::Array(profiles),
        Value::Array(annotations),
    ]);
    Ok((
        format!("{STATEMENT}:{}", crate::sha256(&encode(&record))),
        ObjectHash(
            snapshot
                .try_into()
                .map_err(|_| Error::Integrity("release digest"))?,
        ),
    ))
}

impl Release {
    /// The keys whose signatures cover this exact record. One signature that
    /// does not is an error, because no honest publisher creates it.
    pub fn signers(&self) -> Result<BTreeSet<PublicKey>> {
        let mut signers = BTreeSet::new();
        if self.signatures.is_empty() {
            return Ok(signers);
        }
        let (purpose, snapshot) = statement(self)?;
        for signature in &self.signatures {
            let valid = hex::decode(&signature.cose)
                .ok()
                .and_then(|cose| parse_cose_sign1(&cose).ok())
                .is_some_and(|signed| {
                    signed.purpose() == purpose
                        && signed.snapshot() == snapshot
                        && signed.key_id() == Some(signature.key.0.as_slice())
                        && signed.verify_ed25519(&signature.key.0).unwrap_or(false)
                });
            if !valid {
                return Err(Error::Integrity("release signature"));
            }
            signers.insert(signature.key);
        }
        Ok(signers)
    }

    /// Whether both records publish the same archive under the same name.
    /// Signatures can be added to a release later.
    pub fn same_content(&self, other: &Self) -> bool {
        self.reference == other.reference
            && self.artifact == other.artifact
            && self.profile == other.profile
    }

    /// Why another record cannot take this one's name.
    pub(crate) fn conflict(&self, other: &Self) -> Error {
        let reference = &self.reference;
        Error::Conflict(if self.artifact != other.artifact {
            format!(
                "{reference} already names another archive, and a release never changes; publish a new version"
            )
        } else {
            match &self.profile {
                Some(profile) => {
                    format!("{reference} already holds this archive with --profile {profile}")
                }
                None => format!("{reference} already holds this archive without --profile"),
            }
        })
    }

    /// Combine this record with the one that a registry holds under the same
    /// name. Fails with [`Error::Conflict`] if they publish different things.
    /// Otherwise this record gains the signatures that only the other one has.
    /// A [`Backend`](crate::Backend) calls this before it stores a release.
    pub fn merge(&mut self, existing: &Self) -> Result<()> {
        if !existing.same_content(self) {
            return Err(existing.conflict(self));
        }
        self.add_signatures(&existing.signatures).map(|_| ())
    }

    /// Add the signatures of keys that have not signed yet. Returns whether
    /// anything changed.
    pub(crate) fn add_signatures(&mut self, added: &[Signature]) -> Result<bool> {
        let before = self.signatures.len();
        for signature in added {
            if self.signatures.iter().all(|row| row.key != signature.key) {
                self.signatures.push(signature.clone());
            }
        }
        if self.signatures.len() > MAX_SIGNATURES {
            return Err(Error::Limit("release signature count"));
        }
        self.signatures.sort_by_key(|row| row.key);
        Ok(self.signatures.len() != before)
    }
}

/// The names that one rule covers: `*`, `NAMESPACE` or `NAMESPACE/NAME`.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(try_from = "String", into = "String")]
pub enum Scope {
    /// Every name, written `*`.
    All,
    /// All names in a namespace.
    Namespace(String),
    /// All versions of one name.
    Name(String, String),
}

impl FromStr for Scope {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self> {
        if text == "*" {
            return Ok(Self::All);
        }
        let (namespace, name) = match text.split_once('/') {
            Some((namespace, name)) => (namespace, Some(name)),
            None => (text, None),
        };
        // A version would look like a stricter rule than this can express.
        if !crate::valid_part(namespace) || name.is_some_and(|name| !crate::valid_part(name)) {
            return Err(Error::Invalid(
                "expected a scope as *, NAMESPACE or NAMESPACE/NAME".into(),
            ));
        }
        Ok(match name {
            Some(name) => Self::Name(namespace.into(), name.into()),
            None => Self::Namespace(namespace.into()),
        })
    }
}

impl TryFrom<String> for Scope {
    type Error = Error;
    fn try_from(text: String) -> Result<Self> {
        text.parse()
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::All => formatter.write_str("*"),
            Self::Namespace(namespace) => formatter.write_str(namespace),
            Self::Name(namespace, name) => write!(formatter, "{namespace}/{name}"),
        }
    }
}

impl From<Scope> for String {
    fn from(scope: Scope) -> Self {
        scope.to_string()
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    /// Any one of these keys is enough.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    keys: BTreeSet<PublicKey>,
    /// Accept releases without a trusted signature.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    unsigned: bool,
}

/// Which publishers may use which names. The most specific rule decides alone,
/// and a name without a rule is refused.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    format: String,
    publishers: BTreeMap<Scope, Rule>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            format: POLICY_FORMAT.into(),
            publishers: BTreeMap::new(),
        }
    }
}

impl Policy {
    /// Trust these keys for every name.
    pub fn for_keys(keys: impl IntoIterator<Item = PublicKey>) -> Self {
        let mut policy = Self::default();
        policy.allow(Scope::All, keys);
        policy
    }

    /// Read a policy file.
    pub fn load(path: &Path) -> Result<Self> {
        let policy: Self = read_json(path, MAX_RECORD_BYTES).map_err(|error| match error {
            Error::NotFound(_) => crate::store::in_file(path, io::ErrorKind::NotFound.into()),
            Error::Json(error) => Error::Invalid(format!("{}: {error}", path.display())),
            error => error,
        })?;
        if policy.format != POLICY_FORMAT {
            return Err(Error::Invalid(format!(
                "{}: unsupported trust policy format",
                path.display()
            )));
        }
        Ok(policy)
    }

    /// Write a policy file, replacing it in one step.
    pub fn save(&self, path: &Path) -> Result<()> {
        let parent = crate::store::parent(path);
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        serde_json::to_writer_pretty(&mut file, self)?;
        writeln!(file)?;
        file.as_file().sync_all()?;
        file.persist(path).map_err(|error| error.error)?;
        flush_directory(parent)?;
        barrier(parent)?;
        Ok(())
    }

    /// Require one of these keys, or one that the scope has already.
    pub fn allow(&mut self, scope: Scope, keys: impl IntoIterator<Item = PublicKey>) {
        self.publishers.entry(scope).or_default().keys.extend(keys);
    }

    /// Accept releases in this scope without a trusted signature.
    pub fn accept_unsigned(&mut self, scope: Scope) {
        self.publishers.entry(scope).or_default().unsigned = true;
    }

    /// Remove one key, or the whole rule. Returns false if it was absent. A
    /// rule without any key stays, and refuses its names.
    pub fn remove(&mut self, scope: &Scope, key: Option<&PublicKey>) -> bool {
        match key {
            None => self.publishers.remove(scope).is_some(),
            Some(key) => self
                .publishers
                .get_mut(scope)
                .is_some_and(|rule| rule.keys.remove(key)),
        }
    }

    fn rule(&self, reference: &Reference) -> Option<&Rule> {
        let Reference {
            namespace, name, ..
        } = reference;
        self.publishers
            .get(&Scope::Name(namespace.clone(), name.clone()))
            .or_else(|| self.publishers.get(&Scope::Namespace(namespace.clone())))
            .or_else(|| self.publishers.get(&Scope::All))
    }

    /// Keep the releases of a catalog page that this policy accepts.
    pub fn filter(&self, page: &mut Page) -> Result<()> {
        for release in std::mem::take(&mut page.releases) {
            match self.check(&release) {
                Ok(_) => page.releases.push(release),
                Err(Error::Untrusted(_) | Error::Integrity(_)) => {
                    page.untrusted.push(release.reference);
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Whether a key may publish under this name.
    pub fn permits(&self, reference: &Reference, key: &PublicKey) -> bool {
        self.rule(reference)
            .is_some_and(|rule| rule.unsigned || rule.keys.contains(key))
    }

    /// Accept a release only if a key that may use its name has signed exactly
    /// this record. Returns that key, or `None` where unsigned is accepted.
    pub fn check(&self, release: &Release) -> Result<Option<PublicKey>> {
        let reference = release.validate()?;
        let signers = release.signers()?;
        let refuse = |reason: &str| Err(Error::Untrusted(format!("{reference} {reason}")));
        let Some(rule) = self.rule(&reference) else {
            return refuse("has no trusted publisher");
        };
        if let Some(key) = signers.intersection(&rule.keys).next() {
            return Ok(Some(*key));
        }
        if rule.unsigned {
            return Ok(None);
        }
        refuse(if signers.is_empty() {
            "is not signed"
        } else {
            "is signed, but not by a publisher that is trusted for this name"
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Artifact, Profile};

    fn key(seed: u8) -> SigningKey {
        SigningKey([seed; 32])
    }

    fn release(reference: &str) -> Release {
        Release {
            reference: reference.into(),
            artifact: Artifact {
                sha256: "a".repeat(64),
                bytes: 4096,
                snapshot_id: "b".repeat(64),
                commit_id: "c".repeat(64),
                profiles: vec![Profile {
                    id: "example.profile".into(),
                    version: 1,
                    root_id: "d".repeat(64),
                }],
                annotations: BTreeMap::from([
                    ("title".into(), Annotation::Text("Sample".into())),
                    ("tags".into(), Annotation::List(vec!["one".into()])),
                ]),
            },
            profile: None,
            signatures: vec![],
        }
    }

    fn signed(reference: &str, seed: u8) -> Release {
        let mut release = release(reference);
        release.signatures = vec![key(seed).sign(&release).unwrap()];
        release
    }

    #[test]
    fn a_signature_covers_every_field_of_the_record() {
        let original = signed("team/sample@1", 1);
        assert_eq!(
            original.signers().unwrap(),
            BTreeSet::from([key(1).public()])
        );
        type Change = (&'static str, fn(&mut Release));
        let changes: [Change; 14] = [
            ("version", |row| row.reference = "team/sample@2".into()),
            ("name", |row| row.reference = "team/other@1".into()),
            ("archive", |row| row.artifact.sha256 = "e".repeat(64)),
            ("length", |row| row.artifact.bytes += 1),
            ("snapshot", |row| row.artifact.snapshot_id = "e".repeat(64)),
            ("commit", |row| row.artifact.commit_id = "e".repeat(64)),
            ("profile", |row| {
                row.profile = Some("example.profile".into());
            }),
            ("profile list", |row| row.artifact.profiles.clear()),
            ("profile version", |row| {
                row.artifact.profiles[0].version = 2;
            }),
            ("profile root", |row| {
                row.artifact.profiles[0].root_id = "e".repeat(64);
            }),
            ("title", |row| {
                let title = Annotation::Text("Other".into());
                row.artifact.annotations.insert("title".into(), title);
            }),
            ("value type", |row| {
                let title = Annotation::List(vec!["Sample".into()]);
                row.artifact.annotations.insert("title".into(), title);
            }),
            ("key", |row| row.signatures[0].key = key(2).public()),
            ("envelope", |row| row.signatures[0].cose.truncate(20)),
        ];
        for (name, change) in changes {
            let mut changed = original.clone();
            change(&mut changed);
            assert!(
                matches!(changed.signers(), Err(Error::Integrity(_))),
                "{name}"
            );
        }
        // Forgeries with the right key ID, statement and snapshot, which only
        // the cryptographic check can tell from the publisher's own signature.
        let genuine = hex::decode(&original.signatures[0].cose).unwrap();
        let body = genuine.len() - 64;
        let by_attacker = hex::decode(&signed("team/sample@1", 2).signatures[0].cose).unwrap();
        let other_name = hex::decode(&signed("team/other@1", 1).signatures[0].cose).unwrap();
        let mut flipped = genuine[body..].to_vec();
        flipped[63] ^= 1;
        for (name, forged) in [
            ("zeros", vec![0; 64]),
            ("one bit", flipped),
            ("another key", by_attacker[body..].to_vec()),
            ("another statement", other_name[body..].to_vec()),
        ] {
            let mut changed = original.clone();
            changed.signatures[0].cose = hex::encode([&genuine[..body], &forged].concat());
            assert!(
                matches!(changed.signers(), Err(Error::Integrity(_))),
                "{name}"
            );
        }
        // One false signature spoils a record even beside a good one.
        let mut mixed = original.clone();
        mixed
            .signatures
            .extend(signed("team/other@1", 2).signatures);
        assert!(mixed.signers().is_err());
    }

    #[test]
    fn the_most_specific_rule_decides_and_unlisted_names_are_refused() {
        let mut policy = Policy::default();
        policy.allow("team".parse().unwrap(), [key(1).public()]);
        policy.allow("team/secret".parse().unwrap(), [key(2).public()]);
        policy.accept_unsigned("scratch".parse().unwrap());
        let accepts = |release: &Release| match policy.check(release) {
            Ok(_) => true,
            Err(Error::Untrusted(_)) => false,
            Err(error) => panic!("{error}"),
        };
        assert!(accepts(&signed("team/sample@1", 1)));
        assert!(!accepts(&signed("team/sample@1", 2)));
        assert!(!accepts(&release("team/sample@1")));
        // The namespace key has no say over a name with its own rule.
        assert!(accepts(&signed("team/secret@1", 2)));
        assert!(!accepts(&signed("team/secret@1", 1)));
        assert!(accepts(&release("scratch/x@1")));
        assert!(!accepts(&signed("teams/sample@1", 1)));
        assert!(!accepts(&signed("tea/sample@1", 1)));
        // Accepting unsigned releases does not accept false signatures.
        let mut forged = signed("scratch/x@1", 1);
        forged.artifact.bytes += 1;
        assert!(matches!(policy.check(&forged), Err(Error::Integrity(_))));
        // Revoking the last key closes the name instead of opening it.
        let scope = "team/secret".parse().unwrap();
        assert!(policy.remove(&scope, Some(&key(2).public())));
        assert!(policy.check(&signed("team/secret@1", 2)).is_err());
        assert!(policy.check(&signed("team/secret@1", 1)).is_err());
        assert!(policy.remove(&scope, None) && !policy.remove(&scope, None));
        assert!(policy.check(&signed("team/secret@1", 1)).is_ok());
        assert!(Policy::default().check(&signed("team/a@1", 1)).is_err());
    }

    #[test]
    fn keys_scopes_and_policies_have_one_spelling() {
        let public = key(1).public();
        assert_eq!(public.to_string().parse::<PublicKey>().unwrap(), public);
        for text in [
            public.to_string().to_uppercase(),
            public.to_string().replace("ed25519:", ""),
            format!("{public}00"),
            "ed25519:".into(),
        ] {
            assert!(text.parse::<PublicKey>().is_err(), "{text}");
        }
        for text in ["*", "team", "team/sample"] {
            assert_eq!(text.parse::<Scope>().unwrap().to_string(), text);
        }
        for text in ["", "team/", "/sample", "team/sample@1", "Team", "team/*"] {
            assert!(text.parse::<Scope>().is_err(), "{text}");
        }
        let mut policy = Policy::for_keys([public]);
        policy.accept_unsigned("scratch".parse().unwrap());
        let text = serde_json::to_string(&policy).unwrap();
        assert_eq!(serde_json::from_str::<Policy>(&text).unwrap(), policy);
        assert!(serde_json::from_str::<Policy>(&text.replace("unsigned", "unsafe")).is_err());
    }

    #[test]
    fn key_files_are_private_and_never_replaced() {
        let root = tempfile::TempDir::new().unwrap();
        let path = root.path().join("publisher.key");
        let key = SigningKey::generate().unwrap();
        assert_ne!(key.0, SigningKey::generate().unwrap().0);
        key.save(&path).unwrap();
        assert_eq!(SigningKey::load(&path).unwrap().0, key.0);
        assert!(matches!(key.save(&path), Err(Error::Io(_))));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
            assert!(matches!(SigningKey::load(&path), Err(Error::Invalid(_))));
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        fs::write(&path, "sac-ed25519-secret:12\n").unwrap();
        let error = SigningKey::load(&path).err().unwrap().to_string();
        assert!(!error.contains("secret:12"), "{error}");
    }
}
