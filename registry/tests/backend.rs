//! A backend of one's own needs only the six required methods.
mod common;

use common::{PROFILE, create, large, reference, titled};
use sac::v1::ReadAt as _;
use sac_registry::{
    Backend, Blob, Connection, Error, Layout, Load, Page, Query, Reference, Release, Result,
    Settings,
    trust::{Policy, SigningKey},
};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    sync::{Arc, Mutex},
};
use tempfile::TempDir;

/// Keeps releases in memory. A database or an object store fits in the same
/// way: records by name, layouts by archive, and blobs by digest.
#[derive(Clone, Default)]
struct Memory {
    settings: Settings,
    state: Arc<Mutex<State>>,
}

#[derive(Default)]
struct State {
    releases: BTreeMap<Reference, Release>,
    layouts: HashMap<String, Layout>,
    blobs: HashMap<Blob, Vec<u8>>,
    /// Blobs that `load` supplied.
    received: usize,
}

impl Backend for Memory {
    fn settings(&self) -> &Settings {
        &self.settings
    }

    fn resolve(&self, reference: &Reference) -> Result<Release> {
        let state = self.state.lock().unwrap();
        let release = state.releases.get(reference).cloned();
        release.ok_or_else(|| Error::NotFound(reference.to_string()))
    }

    fn list(&self, query: &Query) -> Result<Page> {
        let after = query.after.as_deref().map(str::parse).transpose()?;
        let state = self.state.lock().unwrap();
        let mut rows = state
            .releases
            .iter()
            .filter(|(name, _)| after.as_ref().is_none_or(|after| *name > after))
            .map(|(_, release)| release)
            .filter(|release| release.matches(query));
        let limit = query.limit.unwrap_or(100);
        let releases: Vec<_> = rows.by_ref().take(limit).cloned().collect();
        let next = rows.next().and(releases.last());
        Ok(Page {
            next: next.map(|last| last.reference.clone()),
            releases,
            ..Page::default()
        })
    }

    fn layout(&self, release: &Release) -> Result<Layout> {
        let state = self.state.lock().unwrap();
        let layout = state.layouts.get(&release.artifact.sha256).cloned();
        layout.ok_or_else(|| Error::NotFound(release.reference.clone()))
    }

    fn blob(&self, blob: &Blob) -> Result<Vec<u8>> {
        let state = self.state.lock().unwrap();
        state.blobs.get(blob).cloned().ok_or(Error::Missing(1))
    }

    fn publish_layout(
        &self,
        release: &Release,
        layout: &Layout,
        load: Load<'_>,
    ) -> Result<Release> {
        let reference: Reference = release.reference.parse()?;
        let mut release = release.clone();
        match self.resolve(&reference) {
            Ok(existing) => release.merge(&existing)?,
            Err(Error::NotFound(_)) => (),
            Err(error) => return Err(error),
        }
        for blob in layout.blobs() {
            if !self.state.lock().unwrap().blobs.contains_key(&blob) {
                let data = load(&blob)?;
                let mut state = self.state.lock().unwrap();
                state.received += 1;
                state.blobs.insert(blob, data);
            }
        }
        let mut state = self.state.lock().unwrap();
        let digest = release.artifact.sha256.clone();
        state.layouts.insert(digest, layout.clone());
        state.releases.insert(reference, release.clone());
        Ok(release)
    }
}

#[test]
fn six_methods_make_a_complete_registry() {
    let root = TempDir::new().unwrap();
    let save = |name: &str, bytes: &[u8]| {
        let path = root.path().join(name);
        fs::write(&path, bytes).unwrap();
        path
    };
    let (first, second) = (large(0), large(1));
    let memory = Memory::default();
    let registry = Connection::new(memory.clone());
    let key = SigningKey::generate().unwrap();
    let publisher = key.public();
    let keys = [key];
    let publish = |version: &str, bytes: &[u8]| {
        let input = save("input.sac", bytes);
        registry.publish(&reference(version), Some(PROFILE), input, &keys)
    };
    let release = publish("1", &first).unwrap();
    let initial = memory.state.lock().unwrap().received;
    publish("2", &second).unwrap();
    let after = memory.state.lock().unwrap().received;
    assert!((after - initial) * 2 < initial, "versions share blobs");
    assert!(matches!(publish("1", &second), Err(Error::Conflict(_))));

    // Signing, trust, fetching, reading and copying come with the connection.
    let registry = Connection::new(memory.clone()).with_trust(Some(Policy::for_keys([publisher])));
    assert_eq!(registry.resolve(&reference("1")).unwrap(), release);
    let output = root.path().join("output.sac");
    registry.fetch(&release, &output).unwrap();
    assert!(fs::read(&output).unwrap() == first);
    for store in [
        registry.read(&release).unwrap(),
        registry.read_all(&release).unwrap(),
    ] {
        let mut bytes = vec![0; first.len()];
        store.source.read_exact_at(0, &mut bytes).unwrap();
        assert!(bytes == first);
    }
    let page = registry
        .list(&Query {
            limit: Some(1),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(page.releases, std::slice::from_ref(&release));
    assert_eq!(page.next.as_deref(), Some(&*release.reference));
    let directory = create(root.path());
    let copied = registry
        .copy_to(&Connection::new(directory.clone()), &reference("2"))
        .unwrap();
    assert_eq!(directory.resolve(&reference("2")).unwrap(), copied);
}

/// Whatever a backend returns, a connection accepts only what fits together.
#[test]
fn a_connection_checks_every_answer_of_a_backend() {
    let root = TempDir::new().unwrap();
    let memory = Memory::default();
    let registry = Connection::new(memory.clone());
    let publish = |version: &str, title: &str| {
        let path = root.path().join("input.sac");
        fs::write(&path, titled(title)).unwrap();
        registry
            .publish(&reference(version), None, path, &[])
            .unwrap()
    };
    let (one, two) = (publish("1", "One"), publish("2", "Two"));
    let output = root.path().join("output.sac");
    let change = |change: &dyn Fn(&mut State)| change(&mut memory.state.lock().unwrap());
    let refused = |release: &Release, reason: &str| {
        let result = registry.fetch(release, &output);
        assert!(
            matches!(result, Err(Error::Integrity(_))),
            "{reason}: {result:?}"
        );
        assert!(registry.read(release).is_err(), "{reason}");
        assert!(!output.exists(), "{reason}");
    };

    // Another release than the one that was asked for.
    change(&|state| {
        state.releases.insert(reference("1"), two.clone());
    });
    assert!(matches!(
        registry.resolve(&reference("1")),
        Err(Error::Integrity(_))
    ));
    // The layout of another archive.
    change(&|state| {
        let other = state.layouts[&two.artifact.sha256].clone();
        let kept = state.layouts.insert(one.artifact.sha256.clone(), other);
        state.layouts.insert("kept".into(), kept.unwrap());
    });
    refused(&one, "layout");
    // This is noticed before any blob is requested.
    for result in [
        registry.fetch(&one, &output),
        registry.read(&one).map(|_| ()),
    ] {
        assert!(
            matches!(result, Err(Error::Integrity("release and layout binding"))),
            "{result:?}"
        );
    }
    // The right layout with a changed blob, and with a short one.
    let damages: [fn(&mut Vec<u8>); 2] = [|data| data[0] ^= 1, |data| data.truncate(5)];
    for damage in damages {
        change(&|state| {
            let layout = state.layouts["kept"].clone();
            let blob = layout.blobs().remove(0);
            damage(state.blobs.get_mut(&blob).unwrap());
            state.layouts.insert(one.artifact.sha256.clone(), layout);
        });
        let result = registry.fetch(&one, &output);
        assert!(matches!(result, Err(Error::Integrity(_))), "{result:?}");
        assert!(!output.exists());
        // A copy never passes a damaged blob on, not even to a registry that
        // would not notice.
        let other = Memory::default();
        change(&|state| {
            state.releases.insert(reference("1"), one.clone());
        });
        let result = registry.copy_to(&Connection::new(other.clone()), &reference("1"));
        assert!(matches!(result, Err(Error::Integrity(_))), "{result:?}");
        assert!(other.state.lock().unwrap().releases.is_empty());
    }

    /// Always offers the same page again.
    struct Endless(Memory);
    impl Backend for Endless {
        fn settings(&self) -> &Settings {
            self.0.settings()
        }
        fn resolve(&self, reference: &Reference) -> Result<Release> {
            self.0.resolve(reference)
        }
        fn list(&self, _: &Query) -> Result<Page> {
            Ok(Page {
                next: Some(reference("2").to_string()),
                ..Page::default()
            })
        }
        fn layout(&self, release: &Release) -> Result<Layout> {
            self.0.layout(release)
        }
        fn blob(&self, blob: &Blob) -> Result<Vec<u8>> {
            self.0.blob(blob)
        }
        fn publish_layout(&self, _: &Release, _: &Layout, _: Load<'_>) -> Result<Release> {
            Err(Error::Denied("read-only".into()))
        }
    }
    let endless = Connection::new(Endless(memory.clone()));
    let page = endless.list(&Query::default()).unwrap();
    let again = Query {
        after: page.next,
        ..Query::default()
    };
    assert!(matches!(endless.list(&again), Err(Error::Integrity(_))));
}
