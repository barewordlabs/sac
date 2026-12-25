#![allow(dead_code, unused_imports)] // Each test program uses a part of this.

#[path = "../../src/fixture.rs"]
mod fixture;

pub use fixture::{Archive, PROFILE, noise};
use sac_registry::{
    Backend, Connection, Credentials, DEFAULT_MAX_BYTES, Page, Query, Reference, Registry, Release,
    Result, Settings, server,
};
use std::{future::Future, path::Path};
use tokio::sync::oneshot;

pub fn titled(title: &str) -> Vec<u8> {
    Archive {
        title,
        ..Archive::default()
    }
    .build()
}

/// An archive that needs several chunks.
pub fn large(edit: u64) -> Vec<u8> {
    Archive {
        nodes: 3000,
        edit,
        ..Archive::default()
    }
    .build()
}

pub fn create(path: &Path) -> Registry {
    Registry::create(path.join("registry"), DEFAULT_MAX_BYTES).unwrap()
}

/// Any registry by its address, with an optional token.
pub fn connect(address: &str, token: Option<&str>) -> Connection {
    connect_with(address, token, Settings::default())
}

pub fn connect_with(address: &str, token: Option<&str>, settings: Settings) -> Connection {
    let credentials = token.map_or(Credentials::Anonymous, |token| {
        Credentials::Token(token.into())
    });
    Connection::open(&address.parse().unwrap(), credentials, settings).unwrap()
}

/// Resolve and fetch, as one step.
pub fn fetch(registry: &Connection, reference: &Reference, output: &Path) -> Result<Release> {
    let release = registry.resolve(reference)?;
    registry.fetch(&release, output)?;
    Ok(release)
}

pub fn reference(version: &str) -> Reference {
    Reference::new("tests", "investigation", version).unwrap()
}

/// Every stored blob, as paths.
pub fn blobs(registry: &Path) -> Vec<std::path::PathBuf> {
    let mut paths: Vec<_> = std::fs::read_dir(registry.join("registry/objects"))
        .unwrap()
        .flat_map(|entry| std::fs::read_dir(entry.unwrap().path()).unwrap())
        .map(|entry| entry.unwrap().path())
        .collect();
    paths.sort();
    paths
}

/// Flip one byte without changing the length.
pub fn damage(path: &Path) {
    let mut bytes = std::fs::read(path).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    std::fs::write(path, bytes).unwrap();
}

/// A server on its own thread. Dropping it stops the server.
pub struct Server {
    pub address: String,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    pub fn start(app: axum::Router) -> Self {
        Self::with_options(app, server::Options::default())
    }

    pub fn with_options(app: axum::Router, options: server::Options) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let (stop, stopped) = oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(async move {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    let stopped = async {
                        let _ = stopped.await;
                    };
                    server::serve(listener, app, options, stopped)
                        .await
                        .unwrap();
                });
        });
        Self {
            address,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    pub fn registry(registry: &Registry, access: server::Access) -> Self {
        Self::start(server::router(registry.clone(), registry.writable(), access).unwrap())
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.address)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        drop(self.stop.take());
        let result = self.thread.take().unwrap().join();
        if !std::thread::panicking() {
            result.unwrap();
        }
    }
}
