# SAC Registry

SAC Registry publishes immutable sealed SAC1 archives. A release has an exact
`namespace/name@version`, a SAC snapshot and commit ID, and the SHA-256 digest
and length of its downloadable bytes. Versions share the storage that they have
in common. The same registry works as a local directory, as an HTTP service and
through any OCI registry.

- [Install](#install)
- [Use a registry](#use-a-registry)
- [HTTP service](#http-service)
- [OCI registries](#oci-registries)
- [Publishers](#publishers)
- [Maintenance](#maintenance)
- [Use it from Rust](#use-it-from-rust)
- [Limits](#limits)
- [What a release proves](#what-a-release-proves)
- [Storage and protocol format](FORMAT.md)

## Install

Install both commands from the SAC checkout. `sac registry` finds the companion
beside `sac` or on `PATH`. Set `SAC_REGISTRY_BIN` to select another build. The
`sac-registry` executable accepts the same arguments directly.

```sh
cargo install --locked --path .
cargo install --locked --path registry
```

Neither command comes from crates.io. The crate named `sac` there is an
unrelated project.

## Use a registry

`--registry` says where a registry is. All commands work in the same way with
each kind:

| Address | Kind |
| --- | --- |
| `./registry`, `file:///srv/registry` | A directory. The first publication creates it. |
| `https://registry.example` | A server that `sac registry serve` runs |
| `oci://ghcr.io/team/archives` | A repository in an OCI registry, such as GHCR, Docker Hub, ECR, Harbor or zot |

`SAC_REGISTRY` sets a default. Without it, the registry is `./.sac-registry`.

```sh
export SAC_REGISTRY=./registry
sac registry publish team/docs@1 ./docs
sac registry list --prefix team/
sac registry files team/docs@1
sac registry read team/docs@1 guide/start.txt
sac registry extract team/docs@1 ./restored
sac registry unpack team/docs@1 ./unpacked
sac registry fetch team/docs@1 --output docs.sac
sac registry copy team/docs@1 --to oci://ghcr.io/team/archives
```

`publish` takes a directory or a sealed archive. The same content always gives
the same archive. For a live archive, make a sealed copy first, for example with
`sac compact live.sac sealed.sac` or, for a Splice database,
`splice export program.sac --output shared.sac --selection portable`.

A publication of the same bytes under the same name succeeds again. Other bytes
under an existing name fail. `--profile ID` names the declared profile that a
release is mainly for.

`extract` restores symbolic links, which can name paths outside the new
directory. For a publisher that you do not trust, use `unpack`, which extracts
into `content/` with portable names and `report.cbor` without applying links or
permissions (the same safe layout as `sac unpack`).

`copy` works between any two registries. It keeps the signatures and transfers
only what the other registry lacks. The other registry's policy applies.

A new registry needs an empty directory, so a mistyped path never mixes a
registry with other files.

A person at a terminal gets text, and a program that captures the output gets
JSON. `--json` selects JSON at a terminal too. Notices and errors go to standard
error. As with every `sac` command, each one is a line of JSON when it is
captured. The `sac-registry` executable itself writes them as text also then, for
programs that show them to people, and as JSON with `--json`. An error has a
stable `code`: `Invalid`, `Usage`, `NotFound`,
`Deleted`, `Conflict`, `LimitExceeded`, `Integrity`, `Unsupported`, `Untrusted`,
`Denied`, `Transport` or `Io`. The exit status is 0 for success, 2 for arguments
that make no sense and 1 for every other failure. Long commands show their
progress at a terminal.

`list` shows every matching release, as one JSON array for a program. Its filters are
`--profile`, `--profile-version`, `--tag` and `--prefix`. `--limit` and `--after`
select a part of a large catalog.

`fetch --sha256 DIGEST` refuses a release whose archive has another digest. A
download appears at its destination only after its complete digest matches.

When the archive has them in `sac.metadata.v1`, the catalog copies the text
values `sac.registry.title` and `sac.registry.description`, and the list of text
values `sac.registry.tags`. A value of more than 4 KiB stays out of the catalog
and remains in the archive.

## HTTP service

```sh
sac registry --registry ./registry serve --writable
sac registry --registry http://127.0.0.1:8788 publish team/docs@1 ./docs
```

The service listens on `127.0.0.1:8788` and is read-only unless you pass
`--writable`. A client sends only the parts that the registry lacks, on several
connections, and an interrupted download continues where it stopped.

### Access

| Server setting | Effect |
| --- | --- |
| `SAC_REGISTRY_TOKEN` | This token can read and write. |
| `SAC_REGISTRY_READ_TOKEN` | This token can read. |
| `--public-read` | Anyone can read. Writing still needs the first token. |
| None of these | Loopback only. The service refuses requests for other host names. |

A client sends `SAC_REGISTRY_TOKEN`, to the registry's own origin only. Clients
use plain HTTP for loopback addresses only, and follow no redirects.

To serve other machines, set a token or `--public-read` and put a TLS reverse
proxy in front:

```sh
SAC_REGISTRY_TOKEN=... SAC_REGISTRY_READ_TOKEN=... \
  sac registry --registry /srv/sac serve --listen 0.0.0.0:8788 --writable
```

- Allow request bodies of 17 MiB. No request of the client is larger.
- Keep the `ETag`, `Range` and `Content-Length` headers, and do not compress
  responses.
- The service answers each request within 20 seconds. It validates a large
  archive in the background while the client asks for the result.
- `GET /healthz` needs no token and returns 200 when the store is readable.
- The service writes one JSON line per request to standard error. `--quiet`
  turns this off. Lines never contain tokens.
- SIGTERM stops new connections and gives active requests 30 seconds.

[`Dockerfile`](Dockerfile) builds a container that runs the service as an
unprivileged user:

```sh
docker build -f registry/Dockerfile -t sac-registry .
docker run -p 127.0.0.1:8788:8788 -v sac-data:/data -e SAC_REGISTRY_TOKEN \
  sac-registry serve --listen 0.0.0.0:8788 --writable
```

### Watch it

`GET /metrics` returns request counts and latencies for Prometheus, by route,
method and status. It needs a token if the service has one, also with
`--public-read`.

### Read parts of a remote archive

`read` transfers only the parts that hold one file, and authenticates every
object (`--offset N` streams through EOF unless `--length` is also set). For a
large file, it asks for more at a time as it goes. `files` requests
no byte twice, and its requests grow with the listing, so even the largest one
costs no more than fetching the archive. Both repeat a request after a lost
connection, and always for the same archive.

`sac read` can do the same with an archive URL. Name the variable that holds the
token to send one:

```sh
sac read https://registry.example/v1/archives/SHA256 path/in/archive \
  --token-env SAC_REGISTRY_TOKEN
```

## OCI registries

An `oci://` repository needs no server of your own. Versions share layers there
as well. The client uses the first login that it finds:

1. `SAC_REGISTRY_TOKEN`, sent as it is.
2. `SAC_REGISTRY_USERNAME` with `SAC_REGISTRY_PASSWORD`.
3. The entry that `docker login` stored for the same host, also through a Docker
   credential helper.
4. No login. Public repositories permit anonymous reading.

It exchanges a login for a repository token when the registry asks, renews an
expired token, and follows redirects to blob storage without credentials.
`oci+http://` works for loopback addresses. `copy --to` takes a token from
`SAC_REGISTRY_TO_TOKEN`, so that each registry sees only its own.

Every release is one tag. This client never changes a tag that exists, but OCI
lets everyone who can push do so. Sign releases with `--key`, and require the key
when you read. A replaced release then fails instead of passing unnoticed.

`delete`, `gc`, `verify` and `publishers` need a registry directory. Use the tools
of the OCI registry for its own maintenance.

## Publishers

A publisher signs releases with an Ed25519 key. A registry can require the right
key for a name, and a reader can require it as well, without trusting the
registry.

```sh
sac registry keygen publisher.key
sac registry publish team/sample@1 ./sample.sac --key publisher.key
sac registry fetch team/sample@1 --output sample.sac --trust-key ed25519:HEX
```

`keygen` prints the public key. Only the owner can read the key file, and other
commands refuse a key file that other users can read. Set
`SAC_REGISTRY_SIGNING_KEY` to its path to sign without `--key`.

A signature covers the complete release: its name and version, the digest of the
archive, its snapshot and commit, profiles, title and tags. It cannot be moved to
another name, version or archive. To sign an existing release, publish the same
archive again with `--key` and the same `--profile`. Signatures
add up, and publishing never removes one.

### Give names to publishers

Without a policy, everyone who can write can use every name. A policy gives names
to keys:

```sh
sac registry --registry /srv/sac publishers allow team ed25519:HEX
sac registry --registry /srv/sac publishers allow team/secret ed25519:HEX
sac registry --registry /srv/sac publishers allow-unsigned scratch
sac registry --registry /srv/sac publishers show
```

- A scope is `*`, `NAMESPACE` or `NAMESPACE/NAME`. Only the most specific scope
  counts, so the first key above cannot publish `team/secret`.
- One signature by any key of that scope is enough.
- As soon as a policy exists, names without a scope are refused.
- The policy applies to every publication: local, over HTTP and with `copy`. A
  write token alone is no longer enough.
- `publishers remove SCOPE KEY` revokes a key. Existing releases stay, and
  `verify` lists those that the policy no longer accepts.

Change the policy on the registry's machine. It is not reachable over HTTP.

### Decide what to accept

`--trust-key` accepts releases that this key signed. For different keys for
different names, write a policy file with the same commands, and name it with
`--trust` or `SAC_REGISTRY_TRUST`:

```sh
sac registry publishers --file trust.json allow team ed25519:HEX
SAC_REGISTRY_TRUST=trust.json sac registry read team/sample@1 path/in/archive
```

This applies to every command that reads a release, also from an OCI registry. An untrusted
release is an error, and `list` leaves it out. Get public keys from the publisher,
not from the registry. Programs that run `sac-registry`, such as Splice, follow
`SAC_REGISTRY_TRUST` too.

Without a policy, `fetch`, `read` and the other reading commands say on standard error whether a
release is signed and by which key. A false signature is always an error.

## Maintenance

| Command | Effect |
| --- | --- |
| `verify` | Checks each release, signature, layout and stored digest, and the publisher policy. Exits with 1 if there is a problem, and lists the affected releases. |
| `delete REFERENCE` | Withdraws a release. The name stays reserved for the same bytes, so it can never mean something else later. |
| `gc` | Removes storage that no release uses. `--dry-run` only reports. |
| `upgrade` | Converts a registry that version 0.1 wrote. |

- To repair a damaged or missing part, publish the same archive again, or
  `copy` the release from another registry.
- A damaged release record is not replaced, because it could have named other
  bytes. `verify` reports it, and `gc` stops until you restore the record from a
  backup or remove its file.
- `gc` keeps unused files for 24 hours by default, because a remote client sends
  its parts before its release. `--grace-seconds 0` is safe when no remote
  publication is in progress.
- Publications and `gc` can run at the same time, also in different processes on
  one machine. They wait for each other when necessary.
- To back up a registry, copy the directory while no publication runs. Copy
  `releases` first if you cannot prevent publications. `copy` keeps single
  releases in a second registry.
- `upgrade` changes the directory in place. An interrupted upgrade can run again.

## Use it from Rust

`sac_registry::Connection` does what the commands do, with every kind of
registry. The [crate documentation](src/lib.rs) starts with a complete example:

```rust
let registry = Connection::open(
    &"https://registry.example".parse()?,
    Credentials::Anonymous,
    Settings::default(),
)?;
let release = registry.resolve(&"team/docs@1".parse()?)?;
registry.fetch(&release, "docs.sac")?;
```

To keep releases in a place of your own, such as a database or an object store,
implement `Backend`. It has six required methods, and signing, trust, reading and
copying come from `Connection`. [`tests/backend.rs`](tests/backend.rs) is a
complete backend in memory. `Settings` takes an `Observer` that follows long
operations.

## Limits

| Limit | Value |
| --- | --- |
| Archive size | 8 GiB, or `--max-bytes` |
| Frames in an archive | 10,000,000 |
| Stored part | 16 MiB |
| Release record | 256 KiB |
| Releases on one catalog page | 1,000 |
| OCI manifest | 4 MiB, about 27,000 layers |

A registry has no limit on its number of releases. An archive has about one
stored part per 128 KiB up to 512 MiB, and at most a few thousand above that.

## What a release proves

Publication validates SAC framing, every reachable object, resource integrity
and the declared profile roots. It does not decide what a profile's content
means.

- A digest pin proves that the bytes are the expected ones.
- A trusted signature proves that the holder of that key published these bytes
  under this name and version.
- Neither proves that a release is the newest one. A registry can withhold a
  release. Compare versions with the publisher when that matters.

See [SECURITY.md](../SECURITY.md).

See [NOTICE](NOTICE) for the Koda Archive source revision and [LICENSE](LICENSE)
for this companion's license.
